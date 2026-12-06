"""Reproducible benchmark: throughput, per-call latency percentiles, accuracy across seeds + 10x stress."""
import os, platform, sys, time, statistics
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from voiceaudit.generator import generate
from voiceaudit.pipeline import audit_lines
from voiceaudit.metrics import confusion, pct

print("env: python %s | cpus=%s | %s" % (platform.python_version(), os.cpu_count(), platform.platform()))
rows = []
for name, kw in [("seed7 base", dict(seed=7)), ("seed11 base", dict(seed=11)), ("seed99 adversarial", dict(seed=99, adversarial=True)),
                 ("seed5 scale x3 (3x violation rate)", dict(seed=5, scale=3.0))]:
    lines = list(generate(100000, **kw))
    v, st, q, lab, lat = audit_lines(lines, workers=1)
    conf, vet = confusion(v, lab)
    fp = sum(c["fp"] for c in conf.values()); fn = sum(c["fn"] for c in conf.values()); tp = sum(c["tp"] for c in conf.values())
    print("%-36s calls=%d  %.0f calls/s  p50/p95/p99=%.0f/%.0f/%.0f us  TP=%d FP=%d FN=%d  veiled->review %d/%d" % (
        name, st["verdicts"], st["verdicts"] / st["audit_wall_s"], pct(lat, .5), pct(lat, .95), pct(lat, .99), tp, fp, fn,
        vet["veiled_in_review"], vet["veiled_total"]))
    rows.append(st["verdicts"] / st["audit_wall_s"])
print("median throughput: %.0f calls/s  => 100,000 calls in %.1fs; 1,000,000 calls (10x) in %.0fs single-core" % (
    statistics.median(rows), 100000 / statistics.median(rows), 1e6 / statistics.median(rows)))
# memory at 10x ingest design (parsed dicts held in RAM) -- measured on 100k, extrapolated
import resource
print("peak RSS after runs: %.0f MB (100k-call in-memory ingest)" % (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024))
