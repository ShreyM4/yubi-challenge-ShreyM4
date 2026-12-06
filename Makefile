IMAGE := callaudit:local
PYTHON := python3
PYTHONPATH := src

.PHONY: run run-local test bench evaluate clean

run:
	docker build -t $(IMAGE) .
	docker run --rm -v "$$(pwd)/results:/app/results" $(IMAGE)

run-local:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m callaudit.cli audit --input data/sample_calls.jsonl --out results/sample

test:
	PYTHONPATH=$(PYTHONPATH) pytest -q

bench:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m callaudit.cli bench --count 100000 --out results/bench

evaluate:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m callaudit.cli evaluate --out results/holdout

clean:
	rm -rf results/sample results/bench results/holdout __pycache__ .pytest_cache
