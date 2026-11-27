# edgecase-ci

CI stress harness for a small bootable x86 server image. Each job boots the image in QEMU
and drives hostile TLS/HTTP/record streams at it; `/dev/kvm` is used when the runner exposes
it, TCG otherwise.

```
.github/workflows/ci-fuzz.yml   workflow
ci/fuzz/harness.py              driver: boots QEMU, generates traffic, detects crashes
```

## Modes

- `chaos` — mutated handshake records, raw garbage, valid TLS followed by hostile HTTP
- `bounds` — deterministic corpus of length-boundary cases (record/handshake/extension
  size claims, fragmentation, header cuts, bogus record types)

## Crash signals

1. QEMU exits — the image is `-no-reboot`, so any CPU reset ends the VM
2. log gains `check_exception`, `CPU Reset`, `Triple fault`, `KVM: entry failed`
3. the server stops answering the readiness probe for `--dead-after` seconds (hang)

On any signal the job fails and uploads the QEMU log, `result.json`, and the exact bytes
each worker sent last.

## Use

Actions → **ci-fuzz** → Run workflow. `SRC_URL` / `SRC_BRANCH` repository secrets select the
source tree to build; without them the fetch step fails, by design.

Private repos use metered Actions minutes (2,000/month on the free plan); a 8-shard ×
180-minute run is 1,440 minutes.
