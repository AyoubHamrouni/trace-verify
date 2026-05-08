.PHONY: install install-dev test lint format check clean

install:
	pip install -e .

install-dev:
	pip install -e ".[dev]"

test:
	python -m pytest tests/ -v

lint:
	ruff check trace_verify tests

format:
	ruff format trace_verify tests
	ruff check --fix trace_verify tests

typecheck:
	mypy trace_verify

check: lint typecheck test

clean:
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete
	rm -rf .pytest_cache
	rm -rf *.egg-info
	rm -f report_*.json report_*.html
