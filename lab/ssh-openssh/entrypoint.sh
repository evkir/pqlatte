#!/bin/sh
# Runs sshd unprivileged on :2222. Only key exchange matters here: no user
# can log in (no authorized keys, password auth off). SSH_KEX=default keeps
# the release's built-in KexAlgorithms; anything else replaces the list.
set -eu
ssh-keygen -q -t ed25519 -N "" -f hostkey
{
  echo "Port 2222"
  echo "HostKey /srv/ssh/hostkey"
  echo "PidFile none"
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  echo "PubkeyAuthentication no"
  echo "StrictModes no"
  [ "${SSH_KEX}" = "default" ] || echo "KexAlgorithms ${SSH_KEX}"
} > sshd_config
echo "pqlatte-lab: $(ssh -V 2>&1) kex=${SSH_KEX}"
exec "$(command -v sshd)" -D -e -f /srv/ssh/sshd_config
