# Benchmarks

`pqlatte bench` measures libraries behind a [harness](../architecture/writing-a-harness.md):

```bash
pqlatte bench "harness:python -m pqlatte.adapters.liboqs kem"
pqlatte bench "sig-harness:python -m pqlatte.adapters.liboqs sig" \
  "sig-harness:docker run --rm -i pqlatte-lab/ml-dsa:0.1.3" --set 65 -f json -o bench.json
```

For each parameter set and operation it gives the median with its 95% confidence
interval, the 95th percentile, the mean, and CPU time as a share of elapsed time, and the
sizes of public keys, ciphertexts and signatures. Several libraries are shown set by set,
next to each other. `--seconds` is the time per operation.

The harness times itself, because the pipe to it is slower than ML-KEM. One without the
`bench` request is reported as not measured, with exit code 5. The liboqs adapter and the
lab's wolfSSL, ml-dsa and slh-dsa harnesses have it; pqc_kyber's and the Python example
do not.

| Exit | Meaning |
|---|---|
| 0 | everything was measured |
| 2 | a harness did not start, or a wrong option |
| 5 | something could not be measured |

## Reading the numbers

- The interval covers one run. Another load, clock speed or machine moves the result by
  more than that. A CPU share well below 100% means the run was disturbed.
- Libraries do not all do the same work. RustCrypto's ml-dsa signs from the 32-byte seed
  here and expands it each time; liboqs starts from the longer key.
- The liboqs adapter calls it from Python, which adds about a microsecond.
- Peak memory is that of the whole harness process: for the liboqs adapter, mostly Python
  itself.
- **Speed says nothing about constant time.** PQLatte has no timing attack test.
