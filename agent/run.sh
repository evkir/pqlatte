#!/usr/bin/env bash
# Run one task with a local model in the agent sandbox and collect the result.
#
#   agent/run.sh TASK_FILE [MODEL]
#
# 1. clones the current HEAD into .agent/work/<id> (no remote, no hooks)
# 2. runs Claude Code inside the sandbox image against Ollama on the host
# 3. refuses changes to protected paths, then runs the gate itself
#    (format, lint, types, tests) in a fresh container: the agent's own
#    claims do not count
# 4. writes .agent/out/<id>.mbox for review with git am
#
# Env: AGENT_IMAGE (pqlatte-agent:local), AGENT_MAX_TURNS (40),
#      AGENT_CONTEXT_TOKENS (65536, must match OLLAMA_CONTEXT_LENGTH),
#      OLLAMA_URL (http://127.0.0.1:11434), AGENT_CMD (override the agent
#      command, used by the self-test).
set -euo pipefail

task_file=${1:?usage: agent/run.sh TASK_FILE [MODEL]}
model=${2:-qwen3-coder:30b}
image=${AGENT_IMAGE:-pqlatte-agent:local}
max_turns=${AGENT_MAX_TURNS:-40}
ollama=${OLLAMA_URL:-http://127.0.0.1:11434}
# Claude Code does not know local model IDs and would assume a 1M window, so
# it would never compact before Ollama silently truncates. Match Ollama's
# OLLAMA_CONTEXT_LENGTH here.
context=${AGENT_CONTEXT_TOKENS:-65536}
# Paths an agent may never change; checked on the diff, not trusted to settings.
protected='^(\.githooks/|\.github/|agent/|Makefile$|pyproject\.toml$|lab/ground_truth\.json$)'

repo=$(git rev-parse --show-toplevel)
cd "$repo"
[ -f "$task_file" ] || { echo "FAIL no task file: $task_file" >&2; exit 2; }
if [ -z "${AGENT_CMD:-}" ]; then
  curl -fsS "$ollama/api/version" >/dev/null \
    || { echo "FAIL ollama not reachable at $ollama" >&2; exit 2; }
  curl -fsS "$ollama/api/tags" | grep -q "\"name\":\"$model\"" \
    || { echo "FAIL model not pulled: $model" >&2; exit 2; }
fi

id=$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$task_file" .md)
work=.agent/work/$id
out=.agent/out
mkdir -p "$out" .agent/logs
git clone -q --no-hardlinks "$repo" "$work"
git -C "$work" remote remove origin
git -C "$work" config user.name "pqlatte-agent"
git -C "$work" config user.email "agent@localhost"
base=$(git -C "$work" rev-parse HEAD)

sandbox=(docker run --rm --network host --user "$(id -u):$(id -g)"
  --cap-drop ALL --security-opt no-new-privileges --read-only
  --tmpfs /tmp:exec --tmpfs "/home/agent:uid=$(id -u),gid=$(id -g)"
  -e ANTHROPIC_BASE_URL="$ollama" -e ANTHROPIC_AUTH_TOKEN=ollama -e ANTHROPIC_API_KEY=
  -e CLAUDE_CODE_MAX_CONTEXT_TOKENS="$context"
  -v "$repo/$work:/work" "$image")

prompt="$(cat "$task_file")

Rules: work only inside /work. Keep changes minimal. Run \`make check\` before
you finish and fix what it reports. Commit your work with git (English,
imperative subject, no trailers). Never edit .githooks/, .github/, agent/,
Makefile, pyproject.toml or lab/ground_truth.json."

echo "[agent] $id model=$model"
set +e
if [ -n "${AGENT_CMD:-}" ]; then
  "${sandbox[@]}" sh -c "$AGENT_CMD" >".agent/logs/$id.log" 2>&1
else
  "${sandbox[@]}" claude -p "$prompt" --model "$model" --max-turns "$max_turns" \
    >".agent/logs/$id.log" 2>&1
fi
rc=$?
set -e
echo "[agent] exit $rc, log .agent/logs/$id.log"

# Uncommitted leftovers become one commit so nothing is silently dropped.
if [ -n "$(git -C "$work" status --porcelain --untracked-files=all)" ]; then
  git -C "$work" add -A
  git -C "$work" commit -q -m "Agent leftovers for $(basename "$task_file" .md)"
fi
changed=$(git -C "$work" diff --name-only "$base"..HEAD)
[ -n "$changed" ] || { echo "[agent] no changes"; exit 1; }
if bad=$(printf '%s\n' "$changed" | grep -E "$protected"); then
  echo "[agent] REJECT protected paths changed:" >&2
  printf '  %s\n' $bad >&2
  exit 3
fi

echo "[gate] format, lint, types, tests"
if ! "${sandbox[@]}" sh -c 'ruff format --check . && ruff check . && mypy && pytest -q -p no:cacheprovider' \
  >".agent/logs/$id.gate.log" 2>&1; then
  echo "[gate] FAIL, see .agent/logs/$id.gate.log" >&2
  exit 4
fi
git -C "$work" format-patch -q --stdout "$base"..HEAD >"$out/$id.mbox"
echo "[agent] OK $(git -C "$work" rev-list --count "$base"..HEAD) commit(s) -> $out/$id.mbox"
