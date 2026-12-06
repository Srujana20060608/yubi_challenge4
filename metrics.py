"""Per-rule confusion metrics against labelled data + Wilson intervals + latency percentiles."""
import math
from .rules import RULE_IDS


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    ph = k / n
    d = 1 + z * z / n
    c = ph + z * z / (2 * n)
    a = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n))
    return ((c - a) / d, (c + a) / d)


def confusion(verdicts, labels):
    m = {r: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for r in RULE_IDS}
    vet = {"veiled_total": 0, "veiled_in_review": 0}
    for v in verdicts:
        lab = labels.get(v["call_id"])
        if lab is None:
            continue
        pred = {x[0] for x in v["violations"]}
        truth = set(lab)
        for r in RULE_IDS:
            key = ("tp" if r in truth else "fp") if r in pred else ("fn" if r in truth else "tn")
            m[r][key] += 1
        if "VA09v" in truth:
            vet["veiled_total"] += 1
            vet["veiled_in_review"] += bool(v["review"])
    out = {}
    for r, c in m.items():
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        pos = tp + fn
        out[r] = dict(c, positives=pos,
                      precision=(tp / (tp + fp)) if tp + fp else None,
                      recall=(tp / pos) if pos else None,
                      recall_ci95=[round(x, 4) for x in wilson(tp, pos)] if pos else None)
    return out, vet


def pct(sorted_lat, q):
    return sorted_lat[min(len(sorted_lat) - 1, int(q * len(sorted_lat)))] / 1000.0 if sorted_lat else 0.0
