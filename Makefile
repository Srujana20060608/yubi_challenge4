PY ?= python3
export PYTHONPATH := src

.PHONY: run test bench adversarial sample clean
## One command: generate 100,000 labelled calls, audit them, print per-rule metrics, write out/report.html
run:
	$(PY) -m voiceaudit run --n 100000 --out out

test:
	$(PY) -m unittest discover -s tests

## Reproduce SUBMISSION.md section 6 (3 seeds, scale/adversarial variants, 10x stress)
bench:
	$(PY) scripts/bench.py

adversarial:
	$(PY) -m voiceaudit run --n 100000 --adversarial --seed 99 --out out_adv

clean:
	rm -rf out out_adv bench_out

## Audit the small committed sample (instant): python -m voiceaudit audit data/sample_calls.jsonl
sample:
	$(PY) -m voiceaudit audit data/sample_calls.jsonl --out out_sample --workers 1
