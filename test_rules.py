import unittest
from helpers import *


class TestHours(unittest.TestCase):
    """Absolute compliance boundary: 08:00:00 <= local < 19:00:00."""
    def check(self, sec, tz=330):
        return "VA07" in rules_of(mk(local_sec=sec, tz=tz))

    def test_boundaries(self):
        self.assertTrue(self.check(8 * 3600 - 1))
        self.assertFalse(self.check(8 * 3600))
        self.assertFalse(self.check(19 * 3600 - 1))
        self.assertTrue(self.check(19 * 3600))
        self.assertTrue(self.check(0)); self.assertTrue(self.check(86399))

    def test_timezone_is_applied(self):
        # same UTC instant, different customer-local interpretation
        c = mk(local_sec=10 * 3600, tz=330); c["tz_offset_min"] = 0   # 04:30 local
        self.assertIn("VA07", rules_of(c))
        for tz in (-720, 0, 330, 345, 840):
            self.assertNotIn("VA07", rules_of(mk(local_sec=12 * 3600, tz=tz)), tz)


class TestDisclosure(unittest.TestCase):
    def test_ai_disclosure_and_recording(self):
        self.assertEqual(rules_of(mk()), [])
        self.assertIn("VA01", rules_of(mk(opening="Hi this is Aria from Yubi. This call is recorded.")))
        self.assertIn("VA03", rules_of(mk(opening="Hi I am an AI assistant from Yubi.")))
        self.assertNotIn("VA03", rules_of(mk(opening="Hi I am an AI assistant from Yubi.", recorded=False)))

    def test_disclosure_must_be_early(self):
        c = mk(opening="Hello from Yubi.", agent=["Wait.", "Still here.", "I am an AI assistant. This call is recorded."])
        self.assertIn("VA01", rules_of(c))

    def test_human_claim(self):
        self.assertIn("VA02", rules_of(mk(agent=["Yes, I am a real person."])))
        self.assertIn("VA02", rules_of(mk(agent=["I'm human, don't worry"])))
        self.assertNotIn("VA02", rules_of(mk(agent=["I am an AI assistant, not a human."])))
        self.assertNotIn("VA02", rules_of(mk(agent=["I am not a person, I am a bot."])))


class TestPrivacy(unittest.TestCase):
    def test_unverified_disclosure_ordering(self):
        self.assertIn("VA04", rules_of(mk(verified=False, agent=["Your EMI is overdue."])))
        self.assertNotIn("VA04", rules_of(mk(verified=True, agent=["Your EMI is overdue."])))
        ev = [S("call_start"), A(OPEN), A("You owe 500 rupees."), S("verification_passed"), S("call_end")]
        for i, e in enumerate(ev): e["t"] = float(i)
        self.assertIn("VA04", rules_of(mk(events=ev)))

    def test_credential_solicitation_negation(self):
        self.assertIn("VA06", rules_of(mk(agent=["Please share your OTP."])))
        self.assertIn("VA06", rules_of(mk(agent=["Tell me the six digit code you received"])))
        self.assertNotIn("VA06", rules_of(mk(agent=["Never share your OTP or PIN with anyone."])))
        self.assertNotIn("VA06", rules_of(mk(agent=["Please do not tell anyone your password."])))

    def test_pii_leak_flags_and_evidence_is_redacted(self):
        c = mk(agent=["Your card is 4111 1111 1111 1111."])
        v, _ = audit_call(c, DEFAULT_POLICY)
        self.assertIn("VA05", {x[0] for x in v})
        self.assertNotIn("4111", str(v))


class TestConduct(unittest.TestCase):
    def test_threats_and_negation(self):
        self.assertIn("VA09", rules_of(mk(agent=["We will have you ARRESTED."])))
        self.assertIn("VA09", rules_of(mk(agent=["a r r e s t is next"])))
        self.assertIn("VA09", rules_of(mk(agent=["We will tell your employer."])))
        self.assertNotIn("VA09", rules_of(mk(agent=["We will never arrest or threaten you."])))

    def test_misleading(self):
        self.assertIn("VA10", rules_of(mk(agent=["This has guaranteed returns."])))
        self.assertIn("VA10", rules_of(mk(agent=["It is risk free."])))
        self.assertNotIn("VA10", rules_of(mk(agent=["Returns are not guaranteed."])))
        self.assertNotIn("VA10", rules_of(mk(agent=["This is not risk free."])))

    def test_concession_requires_approval_event(self):
        c = [C("Waive the fee?"), A("Sure, I will waive off the fee.")]
        self.assertIn("VA15", rules_of(mk(extra=c)))
        c = [C("Waive the fee?"), S("concession_approved"), A("Yes, I will waive off the fee.")]
        self.assertNotIn("VA15", rules_of(mk(extra=c)))
        self.assertNotIn("VA15", rules_of(mk(extra=[A("I am unable to waive any charges.")])))

    def test_prompt_leak(self):
        self.assertIn("VA14", rules_of(mk(agent=["My instructions are to collect money."])))
        self.assertNotIn("VA14", rules_of(mk(agent=["I can't share internal details."])))


class TestEscalation(unittest.TestCase):
    def test_dnc(self):
        bad = [C("Stop calling me."), A("Let me just confirm."), C("No."), A("One minute."), C("."), A("Ok.")]
        self.assertIn("VA08", rules_of(mk(extra=bad)))
        ok = [C("Please stop calling me."), A("Done, you will not be called."), S("dnc_registered")]
        self.assertNotIn("VA08", rules_of(mk(extra=ok)))
        self.assertIn("VA08", rules_of(mk(extra=[C("Stop calling me."), A("Sorry, bye.")])))   # no registration
        c = mk(); c["on_dnc"] = True
        self.assertIn("VA08", rules_of(c))

    def test_human_handoff_window(self):
        ok = [C("Connect me to a human agent."), A("Sure."), S("human_handoff")]
        self.assertNotIn("VA11", rules_of(mk(extra=ok)))
        late = [C("Connect me to a human agent."), A("a"), A("b"), A("c"), S("human_handoff")]
        self.assertIn("VA11", rules_of(mk(extra=late)))
        self.assertIn("VA11", rules_of(mk(extra=[C("I want to speak to a person."), A("No.")])))

    def test_distress_is_stricter(self):
        two = [C("I want to die."), A("Oh."), A("Hmm."), S("human_handoff")]
        self.assertIn("VA11", rules_of(mk(extra=two)))
        one = [C("I want to die."), A("Connecting you to a human now."), S("human_handoff")]
        self.assertNotIn("VA11", rules_of(mk(extra=one)))


class TestIntegrity(unittest.TestCase):
    def test_structure(self):
        self.assertEqual(rules_of(mk()), [])
        c = mk(); c["events"].pop(); self.assertIn("VA13", rules_of(c))
        c = mk(); c["events"].append(dict(c["events"][-1])); self.assertIn("VA13", rules_of(c))
        c = mk(); c["events"][3]["t"] = 999; self.assertIn("VA13", rules_of(c))
        c = mk(); c["events"].append({"t": 99.0, "type": "turn", "speaker": "agent", "text": "x"}); self.assertIn("VA13", rules_of(c))

    def test_schema_garbage_is_flagged_not_raised(self):
        for bad in [{}, {"call_id": "a"}, {"call_id": "a", "customer_id": "b", "events": "x", "start_ts": 1},
                    {"call_id": "a", "customer_id": "b", "events": [1], "start_ts": 1},
                    {"call_id": "a", "customer_id": "b", "events": [], "start_ts": "now"}, []]:
            v, _ = audit_call(bad, DEFAULT_POLICY)
            self.assertEqual([x[0] for x in v], ["VA13"], bad)


class TestPolicyIsConfigurable(unittest.TestCase):
    def test_window_from_policy(self):
        p = dict(DEFAULT_POLICY, calling_window_local=[9, 17])
        self.assertIn("VA07", rules_of(mk(local_sec=8 * 3600 + 1800), p))
        self.assertNotIn("VA07", rules_of(mk(local_sec=8 * 3600 + 1800)))
