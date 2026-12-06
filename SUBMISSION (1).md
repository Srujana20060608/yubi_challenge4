# Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Sai Srujana Kolli
**Institution & Roll Identifier:** VIT-AP University | 23BCE9529
**GitHub Repository Link:** https://github.com/Srujana20060608/yubi_challenge4
**Target Commit Hash:** a8c5e444b3cccd7455d68aba7ebff8a869c98cb9

## 1. Problem Definition
Autonomous voice agents place ~100,000 calls/day. Compliance must be verified continuously, not sampled: every call needs a reproducible verdict against policy (disclosure, privacy, conduct, escalation, calling limits), replayable evidence, and early warning when agent behaviour regresses.

## 2. Solution Approach with usecase
1. Platform exports each call as a JSON line.
2. Pipeline dedups, shards by customer, checks 15 invariants (VA01–VA15).
3. Compliance reads per-rule metrics, drift alerts and redacted evidence (`report.html`).
4. Ambiguous language (veiled threats) goes to a human-review queue.

Trade-offs: **deterministic rules over an LLM judge** for tier 1 — LLM verdicts are non-reproducible, slow and costly at 100k calls; rules replay identically (audit requirement). An LLM belongs in tier 2, on the review queue. Bias is toward **recall** (any stop-calling phrase counts); humans clear false positives.

## 3. User Interface Design
CLI table plus static dashboard (light/dark): KPIs, per-rule confusion with Wilson CIs, drift alerts, redacted findings.

## 4. System Architecture & Technical Approach
Each rule is a pure function V: Call → set of violations over a normalised view (lower-cased, zero-width stripped, "a-r-r-e-s-t" collapsed, spoken digits "double four" → 44). Sensitive IDs are validated by checksum: Luhn (cards), Verhoeff (Aadhaar, catches all single-digit and adjacent-swap errors), PAN grammar. VA12 is the only stateful rule: n_k(c,d) = rank of call k among customer c's calls on local day d ordered by (start_ts, call_id); violation iff n_k > 3. Drift: per hourly bucket, z = (x − n·p₀)/√(n·p₀(1−p₀)) against a leave-one-out baseline p₀, alert at z ≥ 4; structural rules (hours, attempts, integrity) are excluded. Recall is reported with Wilson 95% intervals. Negation windows ("not guaranteed", "never share your OTP") suppress false convictions.
Stdlib-only Python: regex alternations, dict counters, sorted shards; linear time per call.

## 5. Invariants, Concurrency & Edge Conditions
- **I1** exactly one verdict per `call_id`; conflicting redeliveries pick the min-hash winner and raise VA13.
- **I2** conservation: lines_in = verdicts + duplicates + quarantined.
- **I3** verdict bytes identical for any worker/shard count and input order (tested for 5 configurations plus shuffle).
- **I4** engine never reads ground-truth labels. **I5** no raw card/Aadhaar/PAN digits in any output (evidence redacted).
- Sharding by `customer_id` makes VA12 exact without locks.
- Tests: 07:59:59/08:00:00/18:59:59/19:00:00 boundaries across time zones, negations, spoken/spaced digits, checksum-invalid 16-digit references (must not flag), 3,000 fuzzed calls (never raise), huge turns, midnight rollover, held-out probes.

## 6. Empirical Benchmarks & Performance Metrics
Environment: 1 vCPU, Python 3.12.3, Linux; synthetic labelled data, 100,000 calls per run (`make bench`; seed 11 also 0/0).

| Run | calls/s | p50/p95/p99 per call | FP / FN |
|---|---|---|---|
| base seed 7 | 2,947 | 312/463/608 µs | 0 / 0 (38,906 TP) |
| adversarial (obfuscation 60%) | 3,013 | 305/448/596 µs | 0 / 0 |
| 3× violation rate | 2,726 | 337/511/681 µs | 0 / 0 (106,905 TP) |

100k calls audited in ≈34 s; `make run` end-to-end 46 s. An injected agent regression (threat rate 34.5% vs 2.9%) raised a drift alert at z = 170.8; flat data raised none. All 1,894 veiled threats reached review. **Honest caveat:** perfect scores are in-distribution (I wrote generator and rules). On hand-written probes, 5/5 obfuscated cases were caught but 5 deliberately chosen paraphrases ("involve the authorities") are missed, documented in tests as known gaps. Real recall on production language is unmeasured; it needs a human-labelled sample.

## 7. Trade-Off Analysis & Scalability Limits
Lexicons trade paraphrase recall for determinism and speed. Ingest holds parsed calls in RAM (≈1.1 GB peak at 100k). At **10×**: ≈340 s single-core, ~10 GB RAM (extrapolated), one global dedup dict. Remediation: Kafka partitioned by `customer_id`, per-partition workers with keyed state (VA12 counters with daily TTL), RocksDB/Redis idempotency store keyed by `call_id`, Aho-Corasick/Hyperscan for lexicons, and an LLM judge with a daily budget on the review queue, calibrated on human labels.

## 8. AI Assistance Audit Log
Tools: Claude (Anthropic) for code, tests and docs scaffolding; I review and defend every line.
1. **Flawed logic:** AI-written PII detector slid 12–19-digit windows over every digit run. Benchmark showed VA05 precision 0.57 (126 false positives/3,000 calls): any random 16-digit reference contains five 12-digit windows, each passing Verhoeff with probability 0.1. Fix: validate the whole run; windows only for runs ≥ 20 digits; regression test added.
2. **Subtle bug:** schema check used `e.get("type") not in {…}`; the fuzz test fed a dict type → unhashable `TypeError`. NaN/inf timestamps also crashed `int()`. Fix: `isinstance` checks plus `math.isfinite`.
3. AI's spoken-digit test string had 15 digits, not 16; the engine was right, the test wrong.
