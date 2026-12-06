"""Continuous monitoring: per-hour violation-rate drift vs leave-one-out baseline (one-sided z-test).

Structural rules (VA07 hours, VA12 attempts, VA13 integrity) are functions of the dial schedule / pipeline,
not of agent behaviour, so they are excluded: drift means the *agent model/prompt* regressed.
"""
import math
from collections import defaultdict

DRIFT_RULES = ["VA01", "VA02", "VA03", "VA04", "VA05", "VA06", "VA08", "VA09", "VA10", "VA11", "VA14", "VA15"]


def detect(verdicts, policy):
    buckets = defaultdict(lambda: [0, defaultdict(int)])
    tot, totr = 0, defaultdict(int)
    for v in verdicts:
        if v["start_ts"] is None:
            continue
        b = buckets[int(v["start_ts"] // 3600)]
        b[0] += 1; tot += 1
        for r in {x[0] for x in v["violations"]} & set(DRIFT_RULES):
            b[1][r] += 1; totr[r] += 1
    alerts = []
    for hr, (n, rc) in sorted(buckets.items()):
        if n < policy["drift_min_bucket_calls"]:
            continue
        for r in DRIFT_RULES:
            x = rc.get(r, 0)
            rest_n = tot - n
            if x < policy["drift_min_hits"] or rest_n <= 0:
                continue
            p0 = max((totr[r] - x) / rest_n, 1.0 / (rest_n + 1))
            z = (x - n * p0) / math.sqrt(n * p0 * (1 - p0))
            if z >= policy["drift_z"]:
                alerts.append({"hour_utc_epoch": hr * 3600, "rule": r, "calls": n, "hits": x,
                               "rate": round(x / n, 4), "baseline": round(p0, 4), "z": round(z, 1)})
    return sorted(alerts, key=lambda a: -a["z"])
