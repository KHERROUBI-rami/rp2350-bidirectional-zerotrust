#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico/rand.h"
#include "pico/sha256.h"

/* Prototype key for v2.0.0 testing; do NOT burn a test key into OTP.
 * In production on RP2350, provision a real key into protected OTP
 * and read it exclusively inside ARM TrustZone-M Secure World. */
static const uint8_t SECRET_KEY[32] = "NHSAST_RP2350_ZERO_TRUST_KEY_26!";

// =========================================================
// 1. Hardware-Accelerated HMAC-SHA256 Implementation
// =========================================================
static void hw_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t out_mac[32]) {
    uint8_t k_ipad[64], k_opad[64];
    sha256_result_t inner_res, outer_res;
    pico_sha256_state_t state;

    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (size_t i = 0; i < key_len && i < 64; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    pico_sha256_start_blocking(&state, SHA256_BIG_ENDIAN, false);
    pico_sha256_update_blocking(&state, k_ipad, 64);
    pico_sha256_update_blocking(&state, msg, msg_len);
    pico_sha256_finish(&state, &inner_res);

    pico_sha256_start_blocking(&state, SHA256_BIG_ENDIAN, false);
    pico_sha256_update_blocking(&state, k_opad, 64);
    pico_sha256_update_blocking(&state, inner_res.bytes, 32);
    pico_sha256_finish(&state, &outer_res);

    memcpy(out_mac, outer_res.bytes, 32);
}

// =========================================================
// 2. Pure Software SHA-256 Implementation (Benchmark Baseline)
// =========================================================
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t K_SHA256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sw_sha256_block(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(w[i-15], 7) ^ ROTR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROTR(w[i-2], 17) ^ ROTR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + K_SHA256[i] + w[i];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sw_sha256_two_parts(const uint8_t *p1, size_t l1,
                                const uint8_t *p2, size_t l2,
                                uint8_t out[32]) {
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    uint8_t buf[192];
    size_t total = l1 + l2;
    memcpy(buf, p1, l1);
    memcpy(buf + l1, p2, l2);
    buf[total] = 0x80;
    size_t pad_len = ((total + 8) / 64 + 1) * 64;
    memset(buf + total + 1, 0, pad_len - total - 1);
    uint64_t bit_len = (uint64_t)total * 8;
    for (int i = 0; i < 8; i++) {
        buf[pad_len - 1 - i] = (uint8_t)(bit_len >> (i * 8));
    }
    for (size_t offset = 0; offset < pad_len; offset += 64) {
        sw_sha256_block(state, buf + offset);
    }
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(state[i] >> 24);
        out[i*4+1] = (uint8_t)(state[i] >> 16);
        out[i*4+2] = (uint8_t)(state[i] >> 8);
        out[i*4+3] = (uint8_t)(state[i]);
    }
}

static void sw_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t out_mac[32]) {
    uint8_t k_ipad[64], k_opad[64], inner_hash[32];
    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (size_t i = 0; i < key_len && i < 64; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }
    sw_sha256_two_parts(k_ipad, 64, msg, msg_len, inner_hash);
    sw_sha256_two_parts(k_opad, 64, inner_hash, 32, out_mac);
}

// =========================================================
// 3. Constant-Time Comparison and Incoming Command Verification
// =========================================================
static bool ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        char byte_str[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        char *endptr = NULL;
        long val = strtol(byte_str, &endptr, 16);
        if (endptr != byte_str + 2 || val < 0 || val > 255) return -1;
        out[i] = (uint8_t)val;
    }
    return 0;
}

static uint32_t last_cmd_seq = 0;
static char current_mode[16] = "NORMAL";

static void handle_incoming_command(char *line, uint32_t *telemetry_seq) {
    // Expected format: CMD_SEQ:<n>|NONCE:<hex>|CMD:<cmd>|HMAC:<64 hex>
    char *mac_sep = strstr(line, "|HMAC:");
    if (!mac_sep) {
        printf("CMD_REJECTED|REASON:MISSING_HMAC\n");
        return;
    }

    *mac_sep = '\0'; // Separate payload from signature
    const char *payload = line;
    const char *recv_hex = mac_sep + 6;

    uint8_t recv_mac[32], expected_mac[32];
    if (hex_to_bytes(recv_hex, recv_mac, 32) != 0) {
        printf("CMD_REJECTED|REASON:BAD_HMAC_HEX\n");
        return;
    }

    hw_hmac_sha256(SECRET_KEY, sizeof(SECRET_KEY),
                   (const uint8_t *)payload, strlen(payload), expected_mac);

    if (!ct_memcmp(recv_mac, expected_mac, 32)) {
        printf("CMD_REJECTED|REASON:INVALID_HMAC_TAMPERING\n");
        return;
    }

    // Extract CMD_SEQ
    uint32_t cmd_seq = 0;
    if (sscanf(payload, "CMD_SEQ:%lu|", (unsigned long *)&cmd_seq) != 1) {
        printf("CMD_REJECTED|REASON:BAD_SEQ_FORMAT\n");
        return;
    }

    if (cmd_seq <= last_cmd_seq) {
        printf("CMD_REJECTED|REASON:CMD_REPLAY|SEQ:%lu|LAST:%lu\n",
               (unsigned long)cmd_seq, (unsigned long)last_cmd_seq);
        return;
    }

    last_cmd_seq = cmd_seq;

    // Extract CMD value
    const char *cmd_tag = strstr(payload, "|CMD:");
    const char *cmd_val = cmd_tag ? (cmd_tag + 5) : "UNKNOWN";

    if (strncmp(cmd_val, "SET_MODE=", 9) == 0) {
        snprintf(current_mode, sizeof(current_mode), "%.15s", cmd_val + 9);
    } else if (strcmp(cmd_val, "SYNC_SEQ") == 0) {
        if (telemetry_seq != NULL) {
            *telemetry_seq = 0;
        }
    }

    printf("CMD_EXEC|SEQ:%lu|CMD:%s|MODE:%s\n",
           (unsigned long)cmd_seq, cmd_val, current_mode);
}

int main() {
    stdio_init_all();
    sleep_ms(2000);

    printf("=== RP2350 Bidirectional Zero-Trust Node Ready ===\n");

    uint32_t seq = 1;
    uint8_t hw_mac[32], sw_mac[32];
    char payload[96];
    char cmd_buf[256];
    size_t cmd_idx = 0;
    uint64_t last_telemetry_us = 0;

    while (true) {
        // Read incoming bytes from the host over USB without blocking the loop
        int ch = getchar_timeout_us(0);
        while (ch != PICO_ERROR_TIMEOUT) {
            if (ch == '\n' || ch == '\r') {
                if (cmd_idx > 0) {
                    cmd_buf[cmd_idx] = '\0';
                    if (strncmp(cmd_buf, "CMD_SEQ:", 8) == 0) {
                        handle_incoming_command(cmd_buf, &seq);
                    }
                    cmd_idx = 0;
                }
            } else if (cmd_idx < sizeof(cmd_buf) - 1) {
                cmd_buf[cmd_idx++] = (char)ch;
            }
            ch = getchar_timeout_us(0);
        }

        // Send telemetry packet every 1 second (1,000,000 microseconds)
        uint64_t now_us = time_us_64();
        if (now_us - last_telemetry_us >= 1000000ULL) {
            last_telemetry_us = now_us;

            uint32_t nonce = get_rand_32();
            float temp = 24.0f + (nonce % 200) * 0.05f;

            snprintf(payload, sizeof(payload), "SEQ:%lu|NONCE:%08lX|TEMP:%.2f|MODE:%s",
                     (unsigned long)seq, (unsigned long)nonce, temp, current_mode);

            uint64_t t0 = time_us_64();
            hw_hmac_sha256(SECRET_KEY, sizeof(SECRET_KEY),
                           (const uint8_t *)payload, strlen(payload), hw_mac);
            uint64_t hw_us = time_us_64() - t0;

            uint64_t t1 = time_us_64();
            sw_hmac_sha256(SECRET_KEY, sizeof(SECRET_KEY),
                           (const uint8_t *)payload, strlen(payload), sw_mac);
            uint64_t sw_us = time_us_64() - t1;

            if (memcmp(hw_mac, sw_mac, 32) == 0) {
                printf("%s|HW_US:%llu|SW_US:%llu|HMAC:",
                       payload, (unsigned long long)hw_us, (unsigned long long)sw_us);
                for (size_t i = 0; i < 32; i++) {
                    printf("%02x", hw_mac[i]);
                }
                printf("\n");
            }
            seq++;
        }
    }

    return 0;
}
