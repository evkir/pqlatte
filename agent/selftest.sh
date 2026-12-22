#!/usr/bin/env bash
# Exercise agent/run.sh without a model: stub agents that should pass, be
# rejected for touching protected paths, and fail the gate.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
task=$(mktemp --suffix=.md)
trap 'rm -f "$task"' EXIT
echo "self-test" >"$task"
fails=0

expect() {  # expect CODE "AGENT_CMD" description
  AGENT_CMD=$2 agent/run.sh "$task" >/dev/null 2>&1
  local rc=$?
  if [ "$rc" -eq "$1" ]; then echo "ok   $3"; else echo "BAD  $3 (exit $rc, want $1)"; fails=1; fi
}

expect 0 'printf "\n# agent\n" >> src/pqlatte/verdict.py && git add -A && git commit -qm "Touch"' \
  "committed change passes the gate and lands in an mbox"
expect 0 'printf "\n# agent\n" >> src/pqlatte/verdict.py' \
  "uncommitted leftovers are committed, not dropped"
expect 1 'true' "no changes is not a success"
expect 3 'echo x >> Makefile' "Makefile is protected"
expect 3 'echo x >> .githooks/pre-commit' "commit hook is protected"
expect 3 'echo "{}" > lab/ground_truth.json' "ground truth is protected"
expect 4 'echo "def f( ):pass" >> src/pqlatte/verdict.py' "gate rejects unformatted code"
expect 4 'echo "assert False" > tests/test_zz_agent.py' "gate rejects failing tests"
expect 0 'test "$ANTHROPIC_BASE_URL" = "${OLLAMA_URL:-http://127.0.0.1:11434}" && test "$ANTHROPIC_AUTH_TOKEN" = ollama && test -z "$ANTHROPIC_API_KEY" && test "$CLAUDE_CODE_MAX_CONTEXT_TOKENS" = "${AGENT_CONTEXT_TOKENS:-65536}" && printf "\n# env\n" >> src/pqlatte/verdict.py' \
  "runner passes the Ollama endpoint, dummy auth and context size"
expect 0 'test ! -e /home/agent/.ssh && test -z "${SSH_AUTH_SOCK:-}" && ! git remote | grep -q . && printf "\n# ok\n" >> src/pqlatte/verdict.py' \
  "sandbox has no ssh keys, agent socket or git remote"
exit $fails
