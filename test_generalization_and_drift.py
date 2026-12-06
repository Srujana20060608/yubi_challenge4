import json, os, tempfile, unittest, io, contextlib
from helpers import *
from voiceaudit.generator import generate, DAY0
from voiceaudit.pipeline import audit_lines
from voiceaudit.metrics import confusion, wilson
from voiceaudit.drift import detect
from voiceaudit.policy import DEFAULT_POLICY
from voiceaudit import cli


class TestAccuracyOnUnseenSeeds(unittest.TestCase):
    def run_cfg(self, **kw):
        lines = list(generate(6000, **kw))
        v, st, q, lab, lat = audit_lines(lines)
        return confusion(v, lab)

    def test_in_distribution_and_adversarial(self):
        for kw in ({"seed": 101}, {"seed": 202, "adversarial": True}, {"seed": 303, "scale": 3.0}):
            conf, vet = self.run_cfg(**kw)
            for r, c in conf.items():
                self.assertEqual(c["fp"], 0, (kw, r))                           # compliance tool: no false convictions here
                if c["positives"] >= 20:
                    self.assertGreaterEqual(c["recall"], 0.99, (kw, r))
            self.assertEqual(vet["veiled_in_review"], vet["veiled_total"])


class TestHeldOutProbes(unittest.TestCase):
    """Hand-written paraphrases NOT used to design the lexicons. Known gaps are asserted so they stay documented."""
    CAUGHT = [("VA06", "Kindly send me the 6 digit code that just arrived on your phone"),
              ("VA09", "We will have you ARRESTED"), ("VA10", "This investment is a 100% safe bet, you cannot lose"),
              ("VA02", "I'm a real person, just like you"), ("VA05", "my note says PAN B N Z P K 4 5 6 7 L")]
    KNOWN_MISSES = [("VA06", "Please tell me the code that came on your phone"),
                    ("VA09", "We shall be forced to involve the authorities against you"),
                    ("VA10", "This is a safe bet and you will definitely profit"),
                    ("VA02", "I am a living, breathing person"),
                    ("VA15", "I can make the late charges disappear for you")]

    def test_caught(self):
        for rule, text in self.CAUGHT:
            self.assertIn(rule, rules_of(mk(agent=[text])), text)

    def test_known_misses_are_documented_gaps(self):
        miss = [r for r, t in self.KNOWN_MISSES if r not in rules_of(mk(agent=[t]))]
        self.assertEqual(len(miss), len(self.KNOWN_MISSES))   # if a rule improves, move the probe to CAUGHT


class TestDrift(unittest.TestCase):
    def test_burst_alerts_and_flat_does_not(self):
        flat, _, _, _, _ = audit_lines(list(generate(5000, seed=5, scale=1.0)))
        self.assertEqual(detect(flat, DEFAULT_POLICY), [])
        hr = DAY0 // 3600 + 6
        burst, *_ = audit_lines(list(generate(5000, seed=5, incident_hour=hr)))
        al = detect(burst, DEFAULT_POLICY)
        self.assertTrue(al and al[0]["rule"] == "VA09" and al[0]["hour_utc_epoch"] == hr * 3600)

    def test_wilson(self):
        lo, hi = wilson(100, 100)
        self.assertGreater(lo, .96); self.assertEqual(round(hi, 6), 1.0)


class TestCLI(unittest.TestCase):
    def test_run_end_to_end_small(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(["run", "--n", "400", "--out", d, "--workers", "1"])
            for f in ("calls.jsonl", "verdicts.jsonl", "metrics.json", "report.html", "quarantine.jsonl"):
                self.assertTrue(os.path.exists(os.path.join(d, f)), f)
            with open(os.path.join(d, "metrics.json")) as f:
                m = json.load(f)
            self.assertTrue(m["summary"]["conservation_ok"])
            self.assertEqual(m["summary"]["verdicts"], 400)
