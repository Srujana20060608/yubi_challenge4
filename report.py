"""Static HTML dashboard (no JS, no external assets) + console summary."""
import html
from .rules import NAMES, SEV, RULE_IDS


def _f(x, d=3):
    return "n/a" if x is None else ("%.*f" % (d, x))


def render_html(summary, conf, alerts, examples):
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            r, NAMES[r], SEV[r], c["tp"], c["fp"], c["fn"], _f(c["precision"]), _f(c["recall"]),
            "-" if not c["recall_ci95"] else "[%s, %s]" % (_f(c["recall_ci95"][0]), _f(c["recall_ci95"][1])))
        for r, c in ((r, conf[r]) for r in RULE_IDS if r in conf))
    al = "".join("<tr><td>%s</td><td>%d</td><td>%d/%d</td><td>%.1f%%</td><td>%.1f%%</td><td>%s</td></tr>" % (
        a["rule"], a["hour_utc_epoch"], a["hits"], a["calls"], 100 * a["rate"], 100 * a["baseline"], a["z"]) for a in alerts) \
        or "<tr><td colspan=6>none</td></tr>"
    ex = "".join("<li><b>%s</b> %s &mdash; %s</li>" % (html.escape(e[0]), html.escape(e[1]), html.escape(e[2])) for e in examples)
    s = summary
    return """<!doctype html><meta charset=utf-8><title>Voice Agent Audit</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>:root{--bg:#fff;--fg:#1a1a1a;--mut:#666;--line:#ddd;--bad:#b3261e}
@media(prefers-color-scheme:dark){:root{--bg:#161616;--fg:#eee;--mut:#aaa;--line:#444;--bad:#ff8a80}}
body{font:14px system-ui;background:var(--bg);color:var(--fg);max-width:1000px;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%%;margin:.5rem 0 1.5rem}td,th{border-bottom:1px solid var(--line);padding:4px 8px;text-align:left}
.k{display:inline-block;margin:0 1.5rem .5rem 0}.k b{font-size:1.4rem;display:block}.m{color:var(--mut)}.bad{color:var(--bad)}</style>
<h1>Voice-agent audit report</h1>
<div><span class=k><b>%d</b>calls audited</span><span class=k><b class=bad>%d</b>calls with violations</span>
<span class=k><b>%d</b>critical findings</span><span class=k><b>%d</b>need human review</span>
<span class=k><b>%.0f</b>calls/s</span><span class=k><b>%.0f &micro;s</b>p99 per call</span></div>
<p class=m>Ingest: %d lines, %d duplicates dropped, %d quarantined. One verdict per call_id.</p>
<h2>Per-rule accuracy (vs. construction labels)</h2><table><tr><th>Rule<th>Name<th>Severity<th>TP<th>FP<th>FN<th>Precision<th>Recall<th>Recall 95%% CI (Wilson)</tr>%s</table>
<h2>Drift alerts (hourly bucket vs. leave-one-out baseline)</h2><table><tr><th>Rule<th>Hour (epoch)<th>Hits/Calls<th>Rate<th>Baseline<th>z</tr>%s</table>
<h2>Sample redacted findings</h2><ul>%s</ul>""" % (
        s["verdicts"], s["calls_with_violations"], s["critical_findings"], s["needs_review"], s["calls_per_s"], s["p99_us"],
        s["lines_in"], s["duplicates_dropped"], s["quarantined"], rows, al, ex)
