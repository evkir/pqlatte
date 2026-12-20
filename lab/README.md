# Ground-truth lab

Targets with a known correct answer. PQLatte's verdicts are checked against
them on every relevant change (`.github/workflows/lab.yml`), so a regression
in classification shows up as a failed build, not as a wrong report.

## Run

```bash
docker compose -f lab/compose.yaml up -d --build --wait
python lab/verify.py          # needs `pip install -e .` in the active venv
docker compose -f lab/compose.yaml down -v
```

Manual probe from the host (ports bind to 127.0.0.1 only):

```bash
openssl s_client -connect 127.0.0.1:14433 -tls1_3 -groups X25519:X25519MLKEM768 -brief </dev/null
```

## TLS targets (OpenSSL `s_server`, TLS 1.3 only)

| Service | Port | OpenSSL | Server groups | Expected verdict |
|---|---|---|---|---|
| `tls-pq-only` | 14431 | 3.5.10 | `X25519MLKEM768` | negotiated..negotiated |
| `tls-pq-tiered` | 14432 | 3.5.10 | `X25519MLKEM768/X25519` | negotiated..negotiated |
| `tls-pq-flat` | 14433 | 3.5.10 | `X25519MLKEM768:X25519` | **supported..negotiated** |
| `tls-classical` | 14434 | 3.5.10 | `X25519:secp256r1` | absent..absent |
| `tls-cve-2026-2673` | 14435 | 3.5.5 | `DEFAULT:-X448` | **supported..negotiated** |
| `tls-cve-2026-2673-fixed` | 14436 | 3.5.10 | `DEFAULT:-X448` | negotiated..negotiated |

In OpenSSL 3.5 group lists, `/` separates preference tiers and `:` separates
groups inside one tier. Within a tier the server takes any keyshare the client
already sent; across tiers it sends a HelloRetryRequest for the better group.

- `tls-pq-flat` puts both groups in one tier, so a PQ-capable client that
  key-shares X25519 first gets X25519. PQ is supported but not negotiated.
- `tls-cve-2026-2673`: on OpenSSL 3.5.0 to 3.5.5 (and 3.6.0 to 3.6.1) a group
  list built from `DEFAULT` loses its tiers, so the same downgrade happens with
  a config that looks correct. Fixed in 3.5.6 / 3.6.2.

## Peer profiles

| Profile | Client groups | Role |
|---|---|---|
| `pq-first` | `X25519MLKEM768:X25519` | realistic: key-shares PQ |
| `classical-first` | `X25519:X25519MLKEM768` | realistic: PQ-capable, key-shares X25519 |
| `pq-only` | `X25519MLKEM768` | forced: decides supported vs absent |
| `classical-only` | `X25519:secp256r1` | control: checked, never classified |

The target verdict is the floor..ceiling range over realistic profiles.

## Adding a target

1. Add a service to `compose.yaml` with a fixed image version and config.
2. Run the four probes and record the exact lines in `ground_truth.json`,
   with the verdict range you expect **and why** (comment in compose).
3. `python lab/verify.py` must pass; then try breaking one expectation and
   confirm it fails.

Images: OpenSSL built from the release tarball pinned by sha256; base images
pinned by digest; containers read-only, no capabilities, non-root.
