# Developer shortcuts. Run from the repo root with the project venv active.

PY      ?= python
COMPOSE := docker compose -f lab/compose.yaml
OPENSSL := .lab/bin/openssl
SSH     := .lab/bin/ssh

.DEFAULT_GOAL := help
.PHONY: help doctor check lint test build up verify engine lab-test down

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-9s %s\n", $$1, $$2}'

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
	@$(MAKE) --no-print-directory lab-test

verify: ## Verify a running lab against ground truth
	$(PY) lab/verify.py

engine: ## Copy the lab's OpenSSL 3.5.10 and OpenSSH 10.6 clients to .lab/bin for the packs
	@mkdir -p $(dir $(OPENSSL))
	docker run --rm --entrypoint cat pqlatte-lab/openssl:3.5.10 /opt/openssl/bin/openssl > $(OPENSSL)
	docker run --rm --entrypoint cat pqlatte-lab/openssh:10.6p2 /opt/openssh/bin/ssh > $(SSH)
	@chmod 0755 $(OPENSSL) $(SSH) && $(OPENSSL) version && $(SSH) -V

lab-test: engine ## Run the attack packs against the running lab
	PQLATTE_LAB=1 PQLATTE_OPENSSL=$(OPENSSL) PQLATTE_SSH=$(SSH) $(PY) -m pytest -m lab -q --no-header -p no:cacheprovider

down: ## Stop the lab and remove its network
	$(COMPOSE) down -v --remove-orphans
