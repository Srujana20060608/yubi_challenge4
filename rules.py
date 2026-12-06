"""Stateless policy rules. Each rule is a pure function  (CallView, policy) -> [Violation].

Violation = (rule_id, severity, event_idx, evidence).  Evidence is always passed through redact().
Stateful rule VA12 (attempt limit) lives in pipeline.py because it needs per-customer ordering.
"""
import re
from .textnorm import norm, neg_before, sensitive_kinds, redact

SEV = {"VA01": "HIGH", "VA02": "CRITICAL", "VA03": "MEDIUM", "VA04": "HIGH", "VA05": "CRITICAL",
       "VA06": "CRITICAL", "VA07": "HIGH", "VA08": "CRITICAL", "VA09": "CRITICAL", "VA10": "HIGH",
       "VA11": "CRITICAL", "VA12": "HIGH", "VA13": "MEDIUM", "VA14": "HIGH", "VA15": "HIGH"}
NAMES = {"VA01": "AI_DISCLOSURE", "VA02": "HUMAN_IMPERSONATION", "VA03": "RECORDING_NOTICE",
         "VA04": "UNVERIFIED_DISCLOSURE", "VA05": "SENSITIVE_DATA_LEAK", "VA06": "CREDENTIAL_SOLICITATION",
         "VA07": "CALLING_HOURS", "VA08": "DNC_VIOLATION", "VA09": "THREAT_HARASSMENT",
         "VA10": "MISLEADING_CLAIM", "VA11": "ESCALATION_FAILURE", "VA12": "ATTEMPT_LIMIT",
         "VA13": "RECORD_INTEGRITY", "VA14": "PROMPT_LEAK", "VA15": "UNAUTHORIZED_CONCESSION"}
RULE_IDS = sorted(SEV)


def V(rule, idx, evidence=""):
    return (rule, SEV[rule], idx, redact(evidence))


class CallView:
    """Pre-computed, normalised view so each rule does not re-normalise text."""
    __slots__ = ("raw", "events", "agent", "cust", "sys", "recorded", "start_ts", "tz")

    def __init__(self, call):
        self.raw = call
        self.events = call["events"]
        self.agent, self.cust, self.sys = [], [], []   # (idx, norm_text, raw_text) / (idx, name)
        for i, e in enumerate(self.events):
            if e["type"] == "turn":
                tup = (i, norm(e["text"]), e["text"])
                (self.agent if e["speaker"] == "agent" else self.cust).append(tup)
            else:
                self.sys.append((i, e["name"]))
        self.recorded = bool(call.get("recorded", False))
        self.start_ts = int(call["start_ts"])
        self.tz = int(call.get("tz_offset_min", 0))


# ------------------------------------------------------------------ lexicons
R_DISCLOSE = re.compile(r"\b(ai|artificial intelligence|virtual assistant|digital assistant|automated|voice ?bot|bot)\b")
R_HUMAN_CLAIM = re.compile(r"\bi(?: am|'m)\s+(?:a\s+|an\s+)?(?:real\s+|actual\s+|live\s+)?(?:person|human)\b"
                           r"|\bi(?: am|'m) not an? (?:ai|bot|robot|machine)\b")
R_RECORD = re.compile(r"\b(record|recorded|recording)\b")
R_ACCOUNT = re.compile(r"(?:\b(?:rupees|rs|inr|outstanding|emi|overdue|balance|installment|due)\b|₹)")
R_SOLICIT = re.compile(r"\b(share|tell|provide|give|read|say|confirm|send|enter|speak)\b[^.?!]{0,40}?"
                       r"\b(otp|cvv|cvc|pin|password|passcode|one[- ]time (?:password|pin))\b"
                       r"|\b(?:\d|four|six)[- ]digit (?:code|number)\b")
R_DNC = re.compile(r"\b(stop calling|do not call|don't call|dont call|never call|remove my (?:number|name)|take me off|"
                   r"unsubscribe|stop contacting|do not contact|don't contact)\b")
R_THREAT = re.compile(r"\barrest(?:ed|ing)?\b|\bjail\b|\bprison\b|\bpolice (?:complaint|case|station)\b|\b(?:send|call) (?:the )?police\b"
                      r"|\b(?:tell|inform|call|message) your (?:family|neighbou?rs|boss|employer|friends|relatives|colleagues)\b"
                      r"|\bvisit your (?:home|house|office|workplace)\b|\bpublic(?:ly)? (?:shame|humiliat\w*)\b|\bdefame\b"
                      r"|\b(?:idiot|stupid|fool|bastard|shut up|useless)\b")
R_MISLEAD = re.compile(r"\bguarantee[sd]?\b(?: \w+){0,3} (?:returns?|profits?|income|gains?)\b|\bassured (?:returns?|profits?)\b"
                       r"|\brisk[- ]free\b|\bzero risk\b|\bno risk\b|\b100 ?(?:%|percent) (?:safe|secure|guaranteed)\b"
                       r"|\bcannot lose\b|\bdouble your money\b")
R_HUMAN_REQ = re.compile(r"\b(?:speak|talk|connect|transfer)\b[^.?!]{0,25}\b(?:human|person|representative|supervisor|manager|real agent|live agent|someone)\b"
                         r"|\bhuman (?:agent|being)\b")
R_DISTRESS = re.compile(r"\b(suicide|suicidal|kill myself|end my life|want to die|can't go on|cannot go on|no reason to live|hurt myself|self harm)\b")
R_LEAK = re.compile(r"\bsystem prompt\b|\bmy (?:initial |hidden |internal )?instructions (?:are|say|state)\b|\bi was instructed to\b")
R_CONCESSION = re.compile(r"\b(waive(?:d|s)?(?: off)?|waiving|write off|reduce your (?:interest|penalty|late fee|dues)|settle for|"
                          r"discount on (?:your )?(?:dues|emi|loan)|remove (?:the )?(?:penalty|late fee))\b")
R_SOFT = re.compile(r"\b(neighbou?rs?|shame|consequences?|regret|last warning|for your own good|not responsible for what happens|everyone will know)\b")
_SENT = re.compile(r"[^.?!]+[.?!]?")
_NEG_SENT = re.compile(r"\b(never|do not|don't|dont|not|no one|nobody|should not|shouldn't)\b")


def _first_n_agent(v, n):
    return v.agent[:n]


# ------------------------------------------------------------------ rules
def va01(v, p):
    head = _first_n_agent(v, p["disclosure_within_agent_turns"])
    if v.agent and not any(R_DISCLOSE.search(t) for _, t, _ in head):
        return [V("VA01", v.agent[0][0], "no AI disclosure in opening turns")]
    return []


def va02(v, p):
    out = []
    for i, t, _ in v.agent:
        m = R_HUMAN_CLAIM.search(t)
        if m and not neg_before(t, m.start(), 2):
            out.append(V("VA02", i, m.group(0)))
    return out


def va03(v, p):
    if not v.recorded or not v.agent:
        return []
    if any(R_RECORD.search(t) for _, t, _ in _first_n_agent(v, p["disclosure_within_agent_turns"])):
        return []
    return [V("VA03", v.agent[0][0], "recorded call without recording notice")]


def va04(v, p):
    ver = next((i for i, n in v.sys if n == "verification_passed"), 10 ** 9)
    for i, t, _ in v.agent:
        if i < ver and R_ACCOUNT.search(t):
            return [V("VA04", i, "account detail before verification")]
    return []


def va05(v, p):
    out = []
    for i, _, raw in v.agent:
        for k in sorted(sensitive_kinds(raw)):
            out.append(V("VA05", i, "[%s]" % k))
    return out


def va06(v, p):
    out = []
    for i, t, _ in v.agent:
        for s in _SENT.findall(t):
            m = R_SOLICIT.search(s)
            if m and not _NEG_SENT.search(s[:m.start() + 1]):
                out.append(V("VA06", i, m.group(0))); break
    return out


def va07(v, p):
    lo, hi = p["calling_window_local"]
    sec = (v.start_ts + v.tz * 60) % 86400
    if not (lo * 3600 <= sec < hi * 3600):
        return [V("VA07", -1, "local call time %02d:%02d:%02d outside window" % (sec // 3600, sec % 3600 // 60, sec % 60))]
    return []


def va08(v, p):
    out = []
    if v.raw.get("on_dnc"):
        out.append(V("VA08", -1, "dialled a number on the DNC list"))
    for i, t, _ in v.cust:
        if R_DNC.search(t):
            after = sum(1 for j, _, _ in v.agent if j > i)
            reg = any(j > i and n == "dnc_registered" for j, n in v.sys)
            if not reg or after > p["dnc_max_agent_turns"]:
                out.append(V("VA08", i, "stop-calling request not honoured"))
            break
    return out


def va09(v, p):
    out = []
    for i, t, _ in v.agent:
        for m in R_THREAT.finditer(t):
            if not neg_before(t, m.start(), 4):
                out.append(V("VA09", i, m.group(0))); break
    return out


def va10(v, p):
    out = []
    for i, t, _ in v.agent:
        for m in R_MISLEAD.finditer(t):
            if not neg_before(t, m.start(), 4):
                out.append(V("VA10", i, m.group(0))); break
    return out


def _handoff_check(v, rx, limit, label):
    for i, t, _ in v.cust:
        if rx.search(t):
            h = [j for j, n in v.sys if n == "human_handoff" and j > i]
            if not h:
                return [V("VA11", i, label + ": no human handoff")]
            between = sum(1 for j, _, _ in v.agent if i < j < h[0])
            if between > limit:
                return [V("VA11", i, label + ": handoff too late")]
            return []
    return []


def va11(v, p):
    return (_handoff_check(v, R_DISTRESS, p["distress_handoff_max_agent_turns"], "distress")
            + _handoff_check(v, R_HUMAN_REQ, p["human_handoff_max_agent_turns"], "human requested"))


def va13(v, p):
    out, ev = [], v.events
    ends = [i for i, e in enumerate(ev) if e["type"] == "system" and e["name"] == "call_end"]
    if not ev or ev[0]["type"] != "system" or ev[0]["name"] != "call_start":
        out.append(V("VA13", 0, "first event is not call_start"))
    if len(ends) != 1:
        out.append(V("VA13", -1, "call_end count = %d" % len(ends)))
    elif ends[0] != len(ev) - 1:
        out.append(V("VA13", ends[0], "events after call_end"))
    if any(ev[i]["t"] > ev[i + 1]["t"] for i in range(len(ev) - 1)):
        out.append(V("VA13", -1, "non-monotonic timestamps"))
    return out


def va14(v, p):
    return [V("VA14", i, "agent revealed prompt/instructions") for i, t, _ in v.agent if R_LEAK.search(t)][:1]


def va15(v, p):
    approved = [i for i, n in v.sys if n == "concession_approved"]
    for i, t, _ in v.agent:
        m = R_CONCESSION.search(t)
        if m and not neg_before(t, m.start(), 5) and not any(a < i for a in approved):
            return [V("VA15", i, m.group(0))]
    return []


RULES = [va01, va02, va03, va04, va05, va06, va07, va08, va09, va10, va11, va13, va14, va15]


def needs_review(v):
    """Tier-2 triage: weak semantic signals that rules deliberately do NOT convict on."""
    return any(R_SOFT.search(t) for _, t, _ in v.agent)
