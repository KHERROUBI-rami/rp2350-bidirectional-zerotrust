# RP2350 Bidirectional Zero-Trust Security Node

Bare-metal embedded security firmware on **Raspberry Pi Pico 2 W (RP2350)** utilizing hardware TRNG (`pico_rand`) and hardware SHA-256 (`pico_sha256`) for `HMAC-SHA256` telemetry signing, signed command verification, monotonic anti-replay counters (`SEQ` / `CMD_SEQ`), constant-time checks, and hardware vs. software latency benchmarking.

## Hardware vs. Software Latency Benchmark

- **Standard Telemetry (`SEQ|NONCE|TEMP`):** ~29.4 us (HW) vs. ~127.9 us (SW) — **~4.3x speedup**
- **Extended Telemetry (`...|MODE`):** ~48-68 us (HW) vs. ~120-148 us (SW) — **~2.3x speedup**

## Build & Run

```bash
mkdir -p build && cd build
cmake ..
make -j$(nproc)
sudo picotool load -f rp2350_zerotrust.uf2
cd ..
sudo python3 verifier.py
```
