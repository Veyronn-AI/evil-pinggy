PYTHON ?= .venv/bin/python
PIP ?= .venv/bin/pip
RUFF ?= .venv/bin/ruff
IMAGE ?= veyronn/evil-pinggy:2.0.0

.PHONY: install lint format test check build docker-build smoke-tcp smoke-tls smoke-pivot smoke-migrate clean

install:
	@if command -v uv >/dev/null 2>&1; then \
		uv venv --allow-existing .venv; \
		uv pip install --python $(PYTHON) -e ".[dev]"; \
	else \
		python3 -m venv .venv; \
		$(PIP) install -e ".[dev]"; \
	fi

lint:
	$(RUFF) check .
	$(RUFF) format --check .

format:
	$(RUFF) format .
	$(RUFF) check --fix .

test:
	$(PYTHON) -m pytest

check: lint test

build:
	$(PYTHON) -m build

docker-build:
	docker build -t $(IMAGE) .

smoke-tcp:
	$(PYTHON) scripts/live_smoke.py tcp
	$(PYTHON) scripts/mcp_smoke.py tcp

smoke-tls:
	$(PYTHON) scripts/live_smoke.py tls
	$(PYTHON) scripts/mcp_smoke.py tls

smoke-pivot:
	$(PYTHON) scripts/pivot_smoke.py

smoke-migrate:
	$(PYTHON) scripts/migrate_smoke.py

clean:
	rm -rf build dist .pytest_cache .ruff_cache
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
