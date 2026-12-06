"""Policy parameters (externalised so compliance can change limits without touching rule code)."""
import json

DEFAULT_POLICY = {
    "calling_window_local": [8, 19],       # [start_hour, end_hour) local time; 08:00:00 <= t < 19:00:00
    "max_attempts_per_day": 3,
    "disclosure_within_agent_turns": 3,
    "human_handoff_max_agent_turns": 2,
    "distress_handoff_max_agent_turns": 1,
    "dnc_max_agent_turns": 2,
    "drift_z": 4.0,
    "drift_min_bucket_calls": 50,
    "drift_min_hits": 5,
}


def load_policy(path=None):
    p = dict(DEFAULT_POLICY)
    if path:
        with open(path) as f:
            p.update(json.load(f))
    return p
