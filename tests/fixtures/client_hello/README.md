# Recorded ClientHellos

Raw TLS handshake messages (no record header) sent by unmodified clients to a
local listener on 2026-12-22, default settings, server name not set. The file
name is the profile in `pqlatte.clients`.

| File | Client |
|---|---|
| `chrome-158.bin` | Google Chrome for Testing 158.0.8127.88, headless |
| `go-1.24.bin` | Go 1.25.14, `go 1.25` in go.mod |
| `go-1.26.bin` | Go 1.26.11, `go 1.26` in go.mod |
| `go-1.26.12.bin` | Go 1.27.5, `go 1.27` in go.mod |
| `openssl-3.5.bin` | OpenSSL 3.5.10 `s_client` |

Go picks its defaults from the `go` line of the main module: with `go 1.24`
there, Go 1.26 and later do not offer the NIST-curve hybrids.
