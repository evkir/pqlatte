# Developer shortcuts. Run from the repo root with the project venv active.

PY      ?= python
COMPOSE := docker compose -f lab/compose.yaml

.DEFAULT_GOAL := help
.PHONY: help doctor check lint test build up verify down

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'

doctor: ## Check docker, buildx, venv and the package import
	@docker info >/dev/null 2>&1 && echo "ok   docker daemon" || { echo "FAIL docker daemon: sudo systemctl start docker"; exit 1; }
	@docker buildx version >/dev/null 2>&1 && echo "ok   buildx" || echo "warn buildx missing (Ubuntu: apt install docker-buildx)"
	@test -n "$$VIRTUAL_ENV" && echo "ok   venv $$VIRTUAL_ENV" || { echo "FAIL no venv: . .venv/bin/activate"; exit 1; }
	@$(PY) -c "import pqlatte; print('ok   pqlatte', pqlatte.__version__)" || { echo "FAIL pqlatte not installed: uv pip install -e .[dev]"; exit 1; }

lint: ## ruff format check, ruff, mypy
	ruff format --check .
	ruff check .
	mypy

test: ## pytest with coverage
	pytest --cov

check: lint test ## Everything the commit gate runs

build: ## Build all lab images (targets, KEM probes, clients)
	$(COMPOSE) --profile kem --profile tools build

up: doctor build ## Build and start the lab, then verify it against ground truth
	$(COMPOSE) up -d --wait
	$(PY) lab/verify.py

verify: ## Verify a running lab against ground truth
	$(PY) lab/verify.py

down: ## Stop the lab and remove its network
	$(COMPOSE) down -v --remove-orphans
