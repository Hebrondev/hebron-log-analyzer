.PHONY: install lint format typecheck test cov security audit check demo clean

install:
	python -m pip install -e ".[dev]"

lint:
	ruff check .

format:
	ruff format .

typecheck:
	mypy src

test:
	pytest

cov:
	pytest --cov=hebron_log_analyzer --cov-report=term-missing

security:
	bandit -r src

audit:
	pip-audit --skip-editable

check: lint
	ruff format --check .
	mypy src
	pytest --cov=hebron_log_analyzer --cov-report=term-missing
	bandit -r src
	pip check

demo:
	hla analyze examples/logs --recursive --report console --report html --report json --report csv --output-dir examples/reports

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage coverage.xml build dist *.egg-info
