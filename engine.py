"""Single-call audit: schema validation -> rule evaluation. Never raises on arbitrary input."""
import math
from .rules import CallView, RULES, V, needs_review
from .policy import DEFAULT_POLICY

_ET = ("turn", "system")


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def validate_schema(call):
    """Return error string or None. Cheap structural checks that make rule code safe."""
    if not isinstance(call, dict):
        return "not an object"
    for k in ("call_id", "customer_id", "events", "start_ts"):
        if k not in call:
            return "missing " + k
    if not isinstance(call["events"], list):
        return "events not a list"
    if not _num(call["start_ts"]) or abs(call["start_ts"]) > 1e11:
        return "bad start_ts"
    for e in call["events"]:
        if not isinstance(e, dict) or not isinstance(e.get("type"), str) or e["type"] not in _ET:
            return "bad event type"
        if not _num(e.get("t")):
            return "bad event time"
        if e["type"] == "turn":
            if not isinstance(e.get("speaker"), str) or e["speaker"] not in ("agent", "customer") or not isinstance(e.get("text"), str):
                return "bad turn"
        elif not isinstance(e.get("name"), str):
            return "bad system event"
    tz = call.get("tz_offset_min", 0)
    if not _num(tz) or abs(tz) > 1440:
        return "bad tz"
    if "recorded" in call and not isinstance(call["recorded"], bool):
        return "bad recorded flag"
    return None


def audit_call(call, policy=DEFAULT_POLICY):
    """Returns (violations:list, review:bool). Labels in the call are never read."""
    err = validate_schema(call)
    if err:
        return [V("VA13", -1, "schema: " + err)], False
    v = CallView(call)
    viol = []
    for rule in RULES:
        viol.extend(rule(v, policy))
    return viol, needs_review(v)
