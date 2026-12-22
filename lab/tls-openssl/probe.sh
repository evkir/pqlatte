#!/bin/sh
# Client-side probe, runs inside the lab network.
# Usage: probe.sh HOST PORT GROUPS  ->  "ok=<0|1> group=<name|-> hrr=<0|1>"
out=$(echo | openssl s_client -connect "$1:$2" -tls1_3 -groups "$3" -msg 2>&1)
if printf '%s\n' "$out" | grep -q "^New, TLSv1.3, Cipher is"; then ok=1; else ok=0; fi
g=$(printf '%s\n' "$out" | sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: \(ECDH, \)*\([^,]*\).*/\2/p' | head -1)
[ "$g" = "<NULL>" ] && g=
n=$(printf '%s\n' "$out" | grep -c "<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello")
hrr=0; [ "$n" -ge 2 ] && hrr=1
echo "ok=$ok group=${g:--} hrr=$hrr"
