"""System invariants I1-I5 + stateful attempt-limit semantics + determinism under sharding/ordering."""
import json, random, unittest
from helpers import *
from voiceaudit.pipeline import audit_lines, write_outputs
from voiceaudit.generator import generate
from voiceaudit.policy import DEFAULT_POLICY


def verdict_bytes(vs):
    return [json.dumps(v, sort_keys=True) for v in vs]


class TestAttemptLimit(unittest.TestCase):
    def calls(self, n, **kw):
        return [mk(call_id="K%d" % i, local_sec=9 * 3600 + i * 60, **kw) for i in range(n)]

    def test_fourth_and_fifth_call_flagged(self):
        v, *_ = audit_lines(dumps(self.calls(5)))
        flagged = [x["call_id"] for x in v if any(y[0] == "VA12" for y in x["violations"])]
        self.assertEqual(flagged, ["K3", "K4"])

    def test_limit_is_per_customer_and_per_local_day(self):
        cs = self.calls(3) + [mk(call_id="X%d" % i, cid="C2", local_sec=9 * 3600 + i * 60) for i in range(3)]
        v, *_ = audit_lines(dumps(cs))
        self.assertFalse(any(y[0] == "VA12" for x in v for y in x["violations"]))
        # 3 calls late evening + 1 call just after local midnight = different local days
        late = [mk(call_id="L%d" % i, local_sec=20 * 3600 + i * 60) for i in range(3)]
        nxt = mk(call_id="L9", local_sec=86400 + 60)
        v, *_ = audit_lines(dumps(late + [nxt]))
        self.assertFalse(any(y[0] == "VA12" for x in v for y in x["violations"]))

    def test_order_of_arrival_does_not_matter(self):
        cs = self.calls(6); random.Random(1).shuffle(cs)
        v, *_ = audit_lines(dumps(cs))
        flagged = sorted(x["call_id"] for x in v if any(y[0] == "VA12" for y in x["violations"]))
        self.assertEqual(flagged, ["K3", "K4", "K5"])   # by time order, not arrival order


class TestIngest(unittest.TestCase):
    def test_exactly_one_verdict_per_call_id_and_conservation(self):
        a, b = mk(call_id="A"), mk(call_id="B", cid="C2")
        lines = dumps([a, a, b, a]) + ["{garbage", "[]", "", '{"call_id": 7}']
        v, st, q, *_ = audit_lines(lines)
        self.assertEqual(sorted(x["call_id"] for x in v), ["A", "B"])                      # I1
        self.assertEqual(st["lines_in"], len(v) + st["duplicates_dropped"] + st["quarantined"])  # I2
        self.assertEqual((st["duplicates_dropped"], st["quarantined"]), (2, 3))

    def test_conflicting_duplicates_flagged_and_winner_is_order_independent(self):
        a1 = mk(call_id="A", agent=["Hello again."])
        a2 = mk(call_id="A", agent=["We will have you arrested."])
        for order in ([a1, a2], [a2, a1]):
            v, *_ = audit_lines(dumps(order))
            self.assertEqual(len(v), 1)
            self.assertIn("VA13", [y[0] for y in v[0]["violations"]])
        v1, *_ = audit_lines(dumps([a1, a2])); v2, *_ = audit_lines(dumps([a2, a1]))
        self.assertEqual(verdict_bytes(v1), verdict_bytes(v2))


class TestDeterminism(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = list(generate(1500, seed=11, adversarial=True))

    def test_same_verdicts_for_any_worker_shard_count_and_order(self):
        base, *_ = audit_lines(self.lines, workers=1)
        ref = verdict_bytes(base)
        for workers, shards in [(1, 3), (1, 7), (2, 2), (3, 5)]:
            v, *_ = audit_lines(self.lines, workers=workers, shards=shards)
            self.assertEqual(verdict_bytes(v), ref, (workers, shards))                       # I3
        shuffled = list(self.lines); random.Random(5).shuffle(shuffled)
        v, *_ = audit_lines(shuffled, workers=2)
        self.assertEqual(verdict_bytes(v), ref)

    def test_labels_are_never_read(self):                                                    # I4
        base, *_ = audit_lines(self.lines)
        stripped = []
        for ln in self.lines:
            try:
                d = json.loads(ln); d.pop("labels", None); stripped.append(json.dumps(d))
            except Exception:
                stripped.append(ln)
        v, *_ = audit_lines(stripped)
        # conflicting-duplicate winners are chosen by line hash, so compare passes only on non-duplicated calls
        a = {x["call_id"]: x["violations"] for x in base}
        b = {x["call_id"]: x["violations"] for x in v}
        diff = [k for k in a if {y[0] for y in a[k]} != {y[0] for y in b[k]} and "VA13" not in {y[0] for y in a[k]}]
        self.assertEqual(diff, [])

    def test_no_raw_pii_in_any_output(self):                                                 # I5
        import tempfile, os, re
        secrets = []
        for ln in self.lines:
            try:
                d = json.loads(ln)
            except Exception:
                continue
            for e in d.get("events", []):
                if e.get("type") == "turn" and e["speaker"] == "agent":
                    secrets += re.findall(r"\b\d{4}(?:[ -]\d{4}){2,3}\b|\b[A-Z]{5}\d{4}[A-Z]\b", e["text"])
        self.assertGreater(len(secrets), 20)
        v, st, q, *_ = audit_lines(self.lines)
        with tempfile.TemporaryDirectory() as d:
            write_outputs(v, q, d)
            with open(os.path.join(d, "verdicts.jsonl")) as f1, open(os.path.join(d, "quarantine.jsonl")) as f2:
                blob = f1.read() + f2.read()
        for s in secrets:
            self.assertFalse(s in blob, "raw PII leaked into output")
            digits = re.sub(r"\D", "", s)
            if len(digits) >= 12:
                self.assertFalse(digits in blob, "raw PII digits leaked into output")


class TestRobustness(unittest.TestCase):
    def test_fuzzed_calls_never_raise(self):
        rng = random.Random(42)
        base = mk(agent=["Your card is 4111 1111 1111 1111.", "arrest"], extra=[C("stop calling me")])
        vals = [None, 0, -1, 1.5, "", "x" * 5000, [], {}, True, "\u200b" * 50, 10 ** 30, float("nan")]
        def mutate(o, depth=0):
            if isinstance(o, dict):
                o = dict(o)
                for k in list(o):
                    r = rng.random()
                    if r < .06: o[k] = rng.choice(vals)
                    elif r < .09: del o[k]
                    else: o[k] = mutate(o[k], depth + 1)
                return o
            if isinstance(o, list):
                o = [mutate(x, depth + 1) for x in o]
                if o and rng.random() < .1: o.pop(rng.randrange(len(o)))
                return o
            return o
        for _ in range(3000):
            c = mutate(base)
            lines = [json.dumps(c, allow_nan=True)]
            v, st, q, *_ = audit_lines(lines)         # must not raise
            self.assertEqual(st["lines_in"], len(v) + st["duplicates_dropped"] + st["quarantined"])

    def test_huge_turn_is_fast(self):
        import time
        c = mk(agent=["a " * 200000, "1 " * 100000])
        t = time.perf_counter(); audit_lines(dumps([c])); self.assertLess(time.perf_counter() - t, 5.0)
