#!/bin/sh
# Does an image run at all, as any user and with no rights? Needs no network.
# The verdicts are checked against the lab, see tests/test_lab_image.py.
#
#     docker/smoke.sh IMAGE VERSION
set -eu
image=$1 version=$2
run() {
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
    --user 4242:4242 "$@"
}
test "$(run "$image" --version)" = "pqlatte $version"
run "$image" packs list
run --entrypoint sh "$image" -euc \
  'pqlatte-entrypoint --version >/dev/null; "$PQLATTE_OPENSSL" version; "$PQLATTE_SSH" -V'
run --entrypoint pdftotext "$image" -v
run --entrypoint sh "$image" -euc '$PQLATTE_TLSFUZZER --help' | grep -m 1 -- --no-fuzz
run "$image" scan "harness:python -m pqlatte.adapters.openssl kem" -p mlkem-wycheproof
test -z "$(run --entrypoint find "$image" / -xdev -type f -perm /6000 2>/dev/null)"
echo "ok   $image"
