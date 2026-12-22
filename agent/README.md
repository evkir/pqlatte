# Local agents

Routine work (lint and type fixes, failing tests, small refactors) goes to a
local model through Ollama instead of a hosted one. The agent is the Claude
Code CLI pointed at Ollama's Anthropic-compatible API, run in a container
that has no credentials and cannot push.

## Run

```bash
make agent-image                     # once, and after bumping versions
make agent-selftest                  # stub agents, no model needed
make agent TASK=agent/tasks/fix.md   # default MODEL=qwen3-coder:30b
make agent TASK=... MODEL=qwen3.5:9b
```

The result is `.agent/out/<id>.mbox`. Review it, then apply it the same way as
any other series (`git am`, rebase with `--reset-author`, push). Logs are in
`.agent/logs/`, the throwaway clone in `.agent/work/<id>`.

## What contains the agent

| Layer | What it does |
|---|---|
| Throwaway clone | The agent edits `.agent/work/<id>`, a clone of HEAD with no remote and no hooks. Your checkout is never mounted. |
| Container | Non-root (your uid), all capabilities dropped, `no-new-privileges`, read-only root, empty tmpfs home: no `~/.ssh`, no agent socket, no git or GitHub credentials. |
| Managed settings | `/etc/claude-code/managed-settings.json` outranks anything in the repo: web tools, curl/wget/ssh, git push/remote/fetch/config and package installs are denied; bypass mode is disabled. |
| Protected paths | The runner rejects any change to `.githooks/`, `.github/`, `agent/`, `Makefile`, `pyproject.toml` or `lab/ground_truth.json`, whatever the agent was allowed to do. |
| Independent gate | The runner itself runs ruff format, ruff, mypy and pytest in a fresh container. What the agent says about its own run does not count. |

The container uses the host network to reach Ollama on `127.0.0.1:11434`, so
it is not offline: the denials above are what keep it from fetching or
sending anything. Nothing secret is mounted, and the repo is public.

## Exit codes of agent/run.sh

| Exit | Meaning |
|---|---|
| 0 | gate passed, mbox written |
| 1 | the agent changed nothing |
| 2 | setup problem: no task file, Ollama down, model not pulled |
| 3 | a protected path was changed |
| 4 | the gate failed |

## Ollama

Ollama recommends a 64k context for Claude Code. Set it in your own drop-in,
not in the distribution's `override.conf`. Claude Code does not recognise local
model IDs and would assume a 1M window, so the runner passes
`CLAUDE_CODE_MAX_CONTEXT_TOKENS` (default 65536, override with
`AGENT_CONTEXT_TOKENS`). Keep it equal to `OLLAMA_CONTEXT_LENGTH`: a larger
value lets Ollama cut the prompt before Claude Code compacts it.
