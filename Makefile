# Developer shortcuts. Run from the repo root.

# No venv active: use the project's own, as the commit gate does.
ifeq ($(VIRTUAL_ENV),)
ifneq ($(wildcard .venv/bin/python),)
export VIRTUAL_ENV := $(CURDIR)/.venv
export PATH := $(VIRTUAL_ENV)/bin:$(PATH)
endif
endif

# The shared-OpenSSL targets run as the caller, who may then read their memory map.
export LAB_UID := $(shell id -u)
export LAB_GID := $(shell id -g)

PY      ?= python
COMPOSE := docker compose -f lab/compose.yaml
OPENSSL := .lab/bin/openssl
SSH     := .lab/bin/ssh
IMAGE   ?= pqlatte:local
MODEL   ?= qwen3-coder:30b

.DEFAULT_GOAL := help
.PHONY: help doctor check lint test build up verify engine lab-test image image-test down agent-image agent-selftest agent

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

doctor: ## Check docker, buildx, venv and the package import
	@docker info >/dev/null 2>&1 && echo "ok   docker daemon" || { echo "FAIL docker daemon: sudo systemctl start docker"; exit 1; }
	@docker buildx version >/dev/null 2>&1 && echo "ok   buildx" || echo "warn buildx missing (Ubuntu: apt install docker-buildx)"
	@test -n "$$VIRTUAL_ENV" && echo "ok   venv $$VIRTUAL_ENV" || { echo "FAIL no venv: uv venv"; exit 1; }
	@$(PY) -c "import pqlatte; print('ok   pqlatte', pqlatte.__version__)" || { echo "FAIL pqlatte not installed: uv pip install -e .[dev]"; exit 1; }

lint: ## ruff format check, ruff, mypy
	ruff format --check .
	ruff check .
	mypy

test: ## pytest with coverage
	pytest --cov

check: lint test ## Everything the commit gate runs

build: ## Build all lab images (targets, KEM probes, clients)
	$(COMPOSE) --profile kem --profile tools --profile clients build

up: doctor build ## Build and start the lab, then verify it against ground truth
	$(COMPOSE) up -d --wait
	@$(MAKE) --no-print-directory verify
	@$(MAKE) --no-print-directory lab-test

verify: engine ## Verify a running lab against ground truth
	$(PY) lab/verify.py

engine: ## Copy the lab's OpenSSL 3.5.10 and OpenSSH 10.6 clients to .lab/bin for the packs
	@mkdir -p $(dir $(OPENSSL))
	docker run --rm --entrypoint cat pqlatte-lab/openssl:3.5.10 /opt/openssl/bin/openssl > $(OPENSSL)
	docker run --rm --entrypoint cat pqlatte-lab/openssh:10.6p2 /opt/openssh/bin/ssh > $(SSH)
	@chmod 0755 $(OPENSSL) $(SSH) && $(OPENSSL) version && $(SSH) -V

lab-test: engine ## Run the attack packs against the running lab
	PQLATTE_LAB=1 PQLATTE_OPENSSL=$(OPENSSL) PQLATTE_SSH=$(SSH) $(PY) -m pytest -m lab -q --no-header -p no:cacheprovider

image: ## Build the container image from the working tree (IMAGE=pqlatte:local)
	uv build --wheel
	docker build -f docker/Dockerfile -t $(IMAGE) \
	  --build-arg PQLATTE_VERSION=$$($(PY) -c "import pqlatte; print(pqlatte.__version__)") \
	  --build-arg REVISION=$$(git rev-parse HEAD) .

image-test: ## Run the container image against the running lab
	docker/smoke.sh $(IMAGE) $$($(PY) -c "import pqlatte; print(pqlatte.__version__)")
	PQLATTE_LAB=1 PQLATTE_IMAGE=$(IMAGE) $(PY) -m pytest tests/test_lab_image.py -q --no-header -p no:cacheprovider

down: ## Stop the lab and remove its network
	$(COMPOSE) down -v --remove-orphans

agent-image: ## Build the local-agent sandbox (Claude Code CLI + uv, no credentials)
	docker build -t pqlatte-agent:local agent

agent-selftest: agent-image ## Check the agent runner with stub agents (no model needed)
	agent/selftest.sh

agent: ## Run one task with a local model: make agent TASK=agent/tasks/x.md [MODEL=...]
	@test -n "$(TASK)" || { echo "usage: make agent TASK=path/to/task.md [MODEL=$(MODEL)]"; exit 2; }
	agent/run.sh $(TASK) $(MODEL)
