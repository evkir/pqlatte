#!/bin/sh
# Runs sshd unprivileged on :2222. Only key exchange matters here: no user
# can log in (no authorized keys, password auth off). SSH_KEX=default keeps
# the release's built-in KexAlgorithms; anything else replaces the list.
# SSH_LEGACY=1 adds an RSA-1024 host key and algorithms long given up.
set -eu
ssh-keygen -q -t ed25519 -N "" -f hostkey
if [ "${SSH_LEGACY:-0}" = 1 ]; then
  ssh-keygen -q -t rsa -b 1024 -N "" -f hostkey_rsa
fi
{
  echo "Port 2222"
  echo "HostKey /srv/ssh/hostkey"
  echo "PidFile none"
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  echo "PubkeyAuthentication no"
  echo "StrictModes no"
  # pqlab-ssh-probe goes on to a login as an unknown user, which 9.8 and newer
  # punish by 5 s each, blocking it after four probes. Count them like any other
  # connection without a login; that limit stays, as on a real server.
  if "$(command -v sshd)" -T -f /dev/null -h /srv/ssh/hostkey | grep -qi "^persourcepenalties"; then
    echo "PerSourcePenalties invaliduser:1"
  fi
  if [ "${SSH_LEGACY:-0}" = 1 ]; then
    echo "HostKey /srv/ssh/hostkey_rsa"
    echo "HostKeyAlgorithms ssh-rsa,rsa-sha2-256,ssh-ed25519"
    echo "Ciphers 3des-cbc,aes128-ctr"
    echo "MACs hmac-md5,hmac-sha2-256"
  fi
  [ "${SSH_KEX}" = "default" ] || echo "KexAlgorithms ${SSH_KEX}"
} > sshd_config
echo "pqlatte-lab: $(ssh -V 2>&1) kex=${SSH_KEX}"
exec "$(command -v sshd)" -D -e -f /srv/ssh/sshd_config
