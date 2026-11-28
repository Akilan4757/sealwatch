.PHONY: test lint audit lock demo

test:
	python -m pytest -q

lint:
	python -m ruff check .

audit:
	python -m pip_audit -r requirements.lock

lock:
	python -m piptools compile --generate-hashes --output-file requirements.lock requirements.in

demo:
	python -m sealwatch.cli --version
