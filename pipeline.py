"""Ingest -> dedup -> shard-by-customer -> audit -> deterministic verdict log.

Design invariants (all covered by tests/):
  I1  exactly one verdict per distinct call_id            (idempotent ingest, at-least-once safe)
  I2  conservation: lines_in == verdicts + duplicates_dropped + quarantined
  I3  verdicts are byte-identical for any worker/shard count and any input order
  I4  engine never reads ground-truth labels
  I5  no raw PII reaches any output file
"""
import hashlib
import json
import os
import time
import zlib
from concurrent.futures import ProcessPoolExecutor

from .engine import audit_call
from .rules import V
from .policy import DEFAULT_POLICY


def _h(line: str) -> bytes:
    return hashlib.blake2b(line.encode("utf-8", "surrogatepass"), digest_size=8).digest()


def ingest(lines):
    """Parse + dedup. Returns (calls: dict call_id->(call, conflict), stats, quarantine list)."""
    best, nconf, quarantine = {}, {}, []
    st = {"lines_in": 0, "duplicates_dropped": 0, "quarantined": 0}
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        st["lines_in"] += 1
        try:
            call = json.loads(ln)
            cid, cust = call["call_id"], call["customer_id"]
            if not isinstance(cid, str) or not isinstance(cust, str) or not cid:
                raise ValueError("bad ids")
        except (ValueError, KeyError, TypeError):
            st["quarantined"] += 1
            quarantine.append(ln[:200])
            continue
        h = _h(ln)
        if cid not in best:
            best[cid] = (h, call)
        elif best[cid][0] == h:
            st["duplicates_dropped"] += 1
        else:                                   # conflicting duplicate: deterministic winner = smallest hash
            st["duplicates_dropped"] += 1
            nconf[cid] = True
            if h < best[cid][0]:
                best[cid] = (h, call)
    return {k: (v[1], k in nconf) for k, v in best.items()}, st, quarantine


def _local_day(call):
    try:
        return int((call["start_ts"] + call.get("tz_offset_min", 0) * 60) // 86400)  # NaN/inf -> except
    except (TypeError, ValueError, OverflowError, KeyError):
        return -1


def process_shard(args):
    """Audit one customer-shard. Stateful VA12 is exact because a customer lives in exactly one shard."""
    items, policy = args
    items.sort(key=lambda it: (it[0].get("start_ts") if isinstance(it[0].get("start_ts"), (int, float)) else 0, it[0]["call_id"]))
    counts, out, lat = {}, [], []
    for call, conflict in items:
        t0 = time.perf_counter_ns()
        viol, review = audit_call(call, policy)
        key = (call["customer_id"], _local_day(call))
        n = counts[key] = counts.get(key, 0) + 1
        if n > policy["max_attempts_per_day"]:
            viol.append(V("VA12", -1, "attempt %d today (limit %d)" % (n, policy["max_attempts_per_day"])))
        if conflict:
            viol.append(V("VA13", -1, "conflicting duplicate deliveries"))
        lat.append(time.perf_counter_ns() - t0)
        ts = call.get("start_ts")
        out.append({"call_id": call["call_id"], "customer_id": call["customer_id"],
                    "start_ts": ts if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts == ts and abs(ts) < 1e11 else None,
                    "passed": not viol, "review": review,
                    "violations": [list(x) for x in sorted(viol, key=lambda z: (z[0], z[2]))]})
    return out, lat


def audit_lines(lines, policy=DEFAULT_POLICY, workers=1, shards=None):
    calls, st, quarantine = ingest(lines)
    labels = {cid: c.get("labels") for cid, (c, _) in calls.items() if isinstance(c, dict)}
    n_sh = shards or max(1, workers)
    buckets = [[] for _ in range(n_sh)]
    for cid, (c, conf) in calls.items():
        buckets[zlib.crc32(c["customer_id"].encode()) % n_sh].append((c, conf))
    jobs = [(b, policy) for b in buckets if b]
    t0 = time.perf_counter()
    if workers > 1 and len(jobs) > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            res = list(ex.map(process_shard, jobs))
    else:
        res = [process_shard(j) for j in jobs]
    wall = time.perf_counter() - t0
    verdicts = sorted((v for r, _ in res for v in r), key=lambda v: v["call_id"])
    lat = sorted(x for _, l in res for x in l)
    st["verdicts"] = len(verdicts)
    st["audit_wall_s"] = wall
    return verdicts, st, quarantine, labels, lat


def write_outputs(verdicts, quarantine, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "verdicts.jsonl"), "w") as f:
        for v in verdicts:
            f.write(json.dumps(v, sort_keys=True, separators=(",", ":")) + "\n")
    with open(os.path.join(out_dir, "quarantine.jsonl"), "w") as f:
        from .textnorm import redact
        for q in quarantine:
            f.write(json.dumps({"line_prefix": redact(q)}) + "\n")
