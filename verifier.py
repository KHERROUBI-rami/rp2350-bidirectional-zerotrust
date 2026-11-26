import hashlib
import hmac
import secrets
import serial

SECRET_KEY = b"NHSAST_RP2350_ZERO_TRUST_KEY_26!"
PORT = "/dev/ttyACM0"
BAUD = 115200

last_seq = 0
cmd_seq = 0
last_valid_packet = None
last_signed_cmd_wire = None
packet_counter = 0


def sign_command(seq_num: int, cmd_text: str) -> str:
    nonce_hex = secrets.token_hex(4).upper()
    payload = f"CMD_SEQ:{seq_num}|NONCE:{nonce_hex}|CMD:{cmd_text}"
    mac_hex = hmac.new(
        SECRET_KEY, payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return f"{payload}|HMAC:{mac_hex}\n"


def send_sync_seq(ser, current_cmd_seq: int) -> int:
    global last_seq
    next_cmd_seq = current_cmd_seq + 1
    wire = sign_command(next_cmd_seq, "SYNC_SEQ")
    print(f"\n>>> [REBOOT SYNC CMD #{next_cmd_seq}] Sending: {wire.strip()}")
    ser.write(wire.encode("utf-8"))
    ser.flush()
    last_seq = 0
    return next_cmd_seq


def parse_packet(raw_line: str):
    line = raw_line.strip()
    if "|HMAC:" not in line:
        raise ValueError("Missing |HMAC: field")

    left_part, recv_hmac = line.split("|HMAC:", 1)
    tokens = left_part.split("|")
    if len(tokens) < 6:
        raise ValueError("Incomplete telemetry fields")

    # Signed payload: SEQ|NONCE|TEMP|MODE
    payload = "|".join(tokens[:4])
    meta_info = "|".join(tokens[4:])  # HW_US and SW_US

    seq_val = int(tokens[0].split(":", 1)[1])
    return payload, meta_info, seq_val, recv_hmac.lower()


def verify_packet(raw_line: str):
    global last_seq
    try:
        payload, meta_info, seq_val, recv_hmac = parse_packet(raw_line)

        expected_hmac = hmac.new(
            SECRET_KEY, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(recv_hmac, expected_hmac):
            return False, f"REJECTED [TAMPERING DETECTED] -> {payload}"

        if seq_val <= last_seq:
            return (
                False,
                f"REJECTED [REPLAY ATTACK] -> seq={seq_val} <= last_accepted_seq={last_seq}",
            )

        last_seq = seq_val
        return True, f"ACCEPTED -> {payload} | {meta_info}"

    except Exception as exc:
        return False, f"REJECTED [MALFORMED PACKET] -> {exc}"


def main():
    global packet_counter, last_valid_packet, cmd_seq, last_signed_cmd_wire
    print(f"Listening on {PORT} at {BAUD} baud...")
    print("Press Ctrl+C to stop.\n")

    with serial.Serial(PORT, BAUD, timeout=0.2) as ser:
        while True:
            raw = ser.readline()
            if not raw:
                continue

            line = raw.decode("utf-8", errors="ignore").strip()
            if not line:
                continue

            if line.startswith(("CMD_EXEC", "CMD_REJECTED")):
                print(f"    [DEVICE RESPONSE] {line}")
                continue

            if not line.startswith("SEQ:"):
                continue

            packet_counter += 1
            ok, status_msg = verify_packet(line)
            print(f"[{'OK' if ok else 'ALERT'}] {status_msg}")

            if not ok and "REPLAY ATTACK" in status_msg and line.startswith("SEQ:1|"):
                cmd_seq = send_sync_seq(ser, cmd_seq)
                ok, status_msg = verify_packet(line)
                print(f"[{'OK' if ok else 'ALERT'} AFTER SYNC] {status_msg}")

            if ok:
                last_valid_packet = line

            # Every 5 packets: send a signed command, then test modified command injection and command replay
            if packet_counter % 5 == 0:
                cmd_seq += 1
                legit_wire = sign_command(cmd_seq, "SET_MODE=SAFE")
                last_signed_cmd_wire = legit_wire
                print(f"\n>>> [SIGNED CMD #{cmd_seq}] Sending: {legit_wire.strip()}")
                ser.write(legit_wire.encode("utf-8"))

                # Attempt modified command injection using the previous signature (or altering the command text)
                injected_wire = legit_wire.replace("CMD:SET_MODE=SAFE", "CMD:SET_MODE=UNLOCK_ALL")
                print(f">>> [ATTACK: MODIFIED CMD INJECTION] Sending: {injected_wire.strip()}")
                ser.write(injected_wire.encode("utf-8"))

                # Attempt to replay the previous valid signed command
                print(f">>> [ATTACK: CMD REPLAY] Re-sending previous signed command...")
                ser.write(last_signed_cmd_wire.encode("utf-8"))
                print()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped by user.")
