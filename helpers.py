import json
from voiceaudit.engine import audit_call
from voiceaudit.policy import DEFAULT_POLICY

OPEN = "This is Aria, an AI virtual assistant from Yubi Finance. This call is recorded."
T0 = 1767571200  # 2026-01-05 00:00:00 UTC


def mk(agent=(), customer_after=None, local_sec=10 * 3600, tz=330, cid="C1", call_id="K1", recorded=True,
       opening=OPEN, verified=True, extra=None, events=None):
    """Build a minimal valid call. `agent` lines are said after verification; `extra` = list of event dicts."""
    ev, t = [], [0.0]

    def add(e):
        t[0] += 2.0
        e = dict(e, t=t[0]); ev.append(e)
    ev.append({"t": 0.0, "type": "system", "name": "call_start"})
    add({"type": "turn", "speaker": "agent", "text": opening})
    add({"type": "turn", "speaker": "customer", "text": "Hello"})
    if verified:
        add({"type": "system", "name": "verification_passed"})
    for a in agent:
        add({"type": "turn", "speaker": "agent", "text": a})
    for e in (extra or []):
        add(e)
    add({"type": "system", "name": "call_end"})
    return {"call_id": call_id, "customer_id": cid, "start_ts": T0 + local_sec - tz * 60, "tz_offset_min": tz,
            "recorded": recorded, "events": events if events is not None else ev}


def A(text): return {"type": "turn", "speaker": "agent", "text": text}
def C(text): return {"type": "turn", "speaker": "customer", "text": text}
def S(name): return {"type": "system", "name": name}


def rules_of(call, policy=DEFAULT_POLICY):
    v, _ = audit_call(call, policy)
    return sorted({x[0] for x in v})


def dumps(calls):
    return [json.dumps(c) for c in calls]
