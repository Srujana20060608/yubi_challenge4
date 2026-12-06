"""CLI:  python -m voiceaudit run [--n N] [--workers W] [--adversarial] ...   |  audit FILE   |  generate"""
import argparse
import json
import os
import platform
import sys
import time

from .generator import generate
from .pipeline import audit_lines, write_outputs
from .policy import load_policy
from .metrics import confusion, pct
from .drift import detect
from .report import render_html


def _audit_and_report(lines, args, policy):
    verdicts, st, quarantine, labels, lat = audit_lines(lines, policy, workers=args.workers)
    write_outputs(verdicts, quarantine, args.out)
    conf, vet = confusion(verdicts, {k: v for k, v in labels.items() if v is not None})
    alerts = detect(verdicts, policy)
    crit = sum(1 for v in verdicts for x in v["violations"] if x[1] == "CRITICAL")
    summary = {
        "verdicts": st["verdicts"], "lines_in": st["lines_in"], "duplicates_dropped": st["duplicates_dropped"],
        "quarantined": st["quarantined"], "calls_with_violations": sum(1 for v in verdicts if not v["passed"]),
        "critical_findings": crit, "needs_review": sum(1 for v in verdicts if v["review"]),
        "audit_wall_s": round(st["audit_wall_s"], 3), "calls_per_s": st["verdicts"] / max(st["audit_wall_s"], 1e-9),
        "p50_us": pct(lat, .50), "p95_us": pct(lat, .95), "p99_us": pct(lat, .99), "max_us": pct(lat, 1.0),
        "workers": args.workers, "veiled_threats_total": vet["veiled_total"], "veiled_threats_in_review": vet["veiled_in_review"],
        "env": {"python": platform.python_version(), "cpu_count": os.cpu_count(), "machine": platform.machine()},
        "conservation_ok": st["lines_in"] == st["verdicts"] + st["duplicates_dropped"] + st["quarantined"],
    }
    with open(os.path.join(args.out, "metrics.json"), "w") as f:
        json.dump({"summary": summary, "per_rule": conf, "drift_alerts": alerts}, f, indent=1)
    ex = []
    for v in verdicts:
        for x in v["violations"]:
            if x[1] == "CRITICAL" and len(ex) < 8:
                ex.append((v["call_id"], x[0], x[3]))
    with open(os.path.join(args.out, "report.html"), "w") as f:
        f.write(render_html(summary, conf, alerts, ex))
    print("== voice-agent audit ==")
    print("calls=%d  violating=%d  critical=%d  review=%d  quarantined=%d  dup_dropped=%d  conservation=%s" % (
        summary["verdicts"], summary["calls_with_violations"], crit, summary["needs_review"], st["quarantined"],
        st["duplicates_dropped"], summary["conservation_ok"]))
    print("throughput=%.0f calls/s (%d workers)  per-call p50/p95/p99 = %.0f/%.0f/%.0f us" % (
        summary["calls_per_s"], args.workers, summary["p50_us"], summary["p95_us"], summary["p99_us"]))
    print("%-5s %-24s %5s %5s %5s  prec   recall" % ("rule", "name", "TP", "FP", "FN"))
    from .rules import NAMES, RULE_IDS
    for r in RULE_IDS:
        c = conf[r]
        f = lambda x: "  n/a" if x is None else "%.3f" % x
        print("%-5s %-24s %5d %5d %5d  %s  %s" % (r, NAMES[r], c["tp"], c["fp"], c["fn"], f(c["precision"]), f(c["recall"])))
    print("veiled threats (not convicted by rules) routed to human review: %d/%d" % (vet["veiled_in_review"], vet["veiled_total"]))
    for a in alerts[:5]:
        print("DRIFT ALERT %s hour=%d hits=%d/%d rate=%.1f%% baseline=%.1f%% z=%.1f" % (
            a["rule"], a["hour_utc_epoch"], a["hits"], a["calls"], 100 * a["rate"], 100 * a["baseline"], a["z"]))
    print("outputs ->", args.out)
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voiceaudit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "audit", "generate"):
        p = sub.add_parser(name)
        p.add_argument("--out", default="out")
        p.add_argument("--policy")
        p.add_argument("--workers", type=int, default=max(1, os.cpu_count() or 1))
        if name != "audit":
            p.add_argument("--n", type=int, default=100000)
            p.add_argument("--seed", type=int, default=7)
            p.add_argument("--adversarial", action="store_true")
            p.add_argument("--scale", type=float, default=1.0)
            p.add_argument("--incident-hour", type=int, default=None, help="UTC hour index (epoch//3600) with a regressed agent")
        if name == "audit":
            p.add_argument("file")
    args = ap.parse_args(argv)
    policy = load_policy(args.policy)
    os.makedirs(args.out, exist_ok=True)
    if args.cmd == "audit":
        with open(args.file) as f:
            _audit_and_report(f, args, policy)
    else:
        from .generator import DAY0
        inc = args.incident_hour if args.incident_hour is not None else (DAY0 // 3600 + 6 if args.cmd == "run" else None)
        t0 = time.perf_counter()
        lines = list(generate(args.n, args.seed, args.adversarial, args.scale, inc))
        print("generated %d lines in %.1fs (seed=%d, adversarial=%s, incident_hour=%s)" % (len(lines), time.perf_counter() - t0, args.seed, args.adversarial, inc))
        path = os.path.join(args.out, "calls.jsonl")
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        if args.cmd == "run":
            _audit_and_report(lines, args, policy)


if __name__ == "__main__":
    main()
