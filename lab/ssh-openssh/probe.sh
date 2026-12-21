#!/bin/sh
# Client-side probe, runs inside the lab network.
# Usage: pqlab-ssh-probe HOST PORT KEX_LIST  ->  "ok=<0|1> kex=<name|->"
# ok=1 means key exchange completed; authentication is expected to fail.
out=$(ssh -vv -p "$2" -o KexAlgorithms="$3" -o BatchMode=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=5 "probe@$1" true 2>&1)
k=$(printf '%s\n' "$out" | sed -n 's/^debug1: kex: algorithm: //p' | head -1)
if printf '%s\n' "$out" | grep -q "SSH2_MSG_NEWKEYS received"; then ok=1; else ok=0; k=; fi
echo "ok=$ok kex=${k:--}"
