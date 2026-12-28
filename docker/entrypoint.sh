#!/bin/sh
# ssh refuses to start for a user id that has no name ("No user exists for uid").
# With `docker run --user` that is any id, so give it one.
set -eu
if ! id -un >/dev/null 2>&1 && [ -w /etc/passwd ]; then
  echo "pqlatte:x:$(id -u):$(id -g)::/work:/usr/sbin/nologin" >> /etc/passwd
fi
exec pqlatte "$@"
