#!/bin/sh
# Inside the sandbox: install the project into /work/.venv, then hand over to
# the given command (claude -p ... from the runner, or `make check` for the gate).
set -eu
mkdir -p "$HOME"
if [ ! -x /work/.venv/bin/python ]; then
  uv venv -q /work/.venv
  uv pip install -q --python /work/.venv/bin/python -e "/work[dev]"
fi
PATH="/work/.venv/bin:$PATH"
VIRTUAL_ENV=/work/.venv
export PATH VIRTUAL_ENV
exec "$@"
