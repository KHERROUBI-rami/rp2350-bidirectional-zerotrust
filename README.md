# RP2350 Bidirectional Zero-Trust Security Node

Bare-metal embedded security firmware on **Raspberry Pi Pico 2 W (RP2350)** and host-side verification & attack simulation suite (**Python**) implementing a **Bidirectional Zero-Trust Architecture** over USB CDC serial (`/dev/ttyACM0`).

## Documentation & Beginner Guide

- **Beginner Guide (PDF):** [RP2350 Hardware Security & Zero-Trust Beginner Guide](docs/RP2350%20Hardware%20Security%20%26%20Zero-Trust%20Beginner%20Guide.pdf)
  - Covers core security concepts (`Zero Trust`, `SHA-256`, `HMAC-SHA256`, `TRNG`, `Nonce`, `Constant-Time Comparison`), key differences between hashing, `HMAC`, encryption, and `HTTPS`, system architecture, and benchmark analysis.

## Bidirectional Zero-Trust Scenario

1. **Authenticated Telemetry (Pico 2 W → Host):**
   - The RP2350 reads sensor telemetry, generates a physical 32-bit random nonce using its hardware TRNG (`pico_rand`), increments the monotonic sequence counter (`SEQ`), and signs the frame with `HMAC-SHA256` using the hardware SHA-256 accelerator (`pico_sha256`).
   - The host verifier (`verifier.py`) validates the HMAC in constant time (`hmac.compare_digest`) and verifies that `SEQ` is strictly greater than the last seen sequence number before accepting the frame (`[OK] ACCEPTED`).
2. **Signed Command Execution (Host → Pico 2 W):**
   - The host sends control commands tagged with a fresh nonce, monotonic command sequence (`CMD_SEQ`), and `HMAC-SHA256` signature.
   - The RP2350 verifies the signature in constant time (`ct_memcmp`) and enforces `CMD_SEQ` progression before executing the command.
3. **Built-in Attack & Tampering Simulation:**
   - **Payload / Command Tampering:** Modified frames or commands fail HMAC verification and are immediately dropped (`INVALID_HMAC_TAMPERING`).
   - **Replay Attacks:** Re-transmitted valid frames or old commands are blocked by the monotonic sequence counters (`CMD_REJECTED` / `CMD_REPLAY`).

## Key Security Controls

- **Hardware TRNG (`pico_rand`):** True physical entropy for per-message nonces.
- **Hardware SHA-256 (`pico_sha256`):** Silicon-accelerated `HMAC-SHA256` with live microsecond latency comparison against a pure software C SHA-256 implementation (`time_us_64()`).
- **Monotonic Anti-Replay Counters (`SEQ` & `CMD_SEQ`):** Prevents packet and command replay in both directions.
- **Constant-Time Verification (`ct_memcmp` & `hmac.compare_digest`):** Mitigates timing side-channel attacks.

## Hardware vs. Software Latency Benchmarks

**Standard Telemetry (`SEQ|NONCE|TEMP`):**
- Hardware (`HW_US`): ~27–37 us (~29.4 us avg)
- Software (`SW_US`): ~123–133 us (~127.9 us avg)
- Speedup: **~4.3x faster**

**Extended Telemetry (`...|MODE`):**
- Hardware (`HW_US`): ~48–68 us
- Software (`SW_US`): ~120–148 us
- Speedup: **~2.3x faster**

## Project Structure

- `CMakeLists.txt`
- `pico_sdk_import.cmake`
- `main.c`
- `verifier.py`
- `.gitignore`
- `README.md`
- `docs/RP2350 Hardware Security & Zero-Trust Beginner Guide.pdf`

## Build & Run

- `mkdir -p build && cd build`
- `cmake ..`
- `make -j$(nproc)`
- `sudo picotool load -f rp2350_zerotrust.uf2`
- `cd .. && sudo python3 verifier.py`

## Security Note

This project uses `HMAC-SHA256` to guarantee **integrity** and **authenticity** over serial telemetry and commands (payload fields remain readable rather than encrypted; encryption or TLS can be layered separately when confidentiality is required). Never commit production secret keys to public repositories.


## Production Hardening & Reboot Handling (v2 Roadmap)

- **Key Provisioning (`OTP` & `ARM TrustZone-M`):** Move the hardcoded prototype key into protected RP2350 One-Time Programmable (`OTP`) memory isolated inside the Secure World to prevent extraction via flash dumps.
- **Confidentiality (`AEAD`):** Pair `HMAC-SHA256` integrity/authenticity with authenticated encryption (`AES-GCM` or `ChaCha20-Poly1305`) when payload confidentiality is required.
- **Reboot Counter Sync (`Challenge-Response Handshake`):** Resetting the RP2350 resets volatile `RAM` counters (`SEQ` / `CMD_SEQ`), which can trigger `REPLAY` rejections on the host. Use a startup `HELLO / CHALLENGE` session handshake or non-volatile monotonic counters (`OTP` / wear-leveled flash) across reboots.
