import hashlib
import hmac
import json
import queue
import random
import secrets
import threading
from datetime import datetime

import serial
from nicegui import ui

import verifier

MAX_CHART_POINTS = 20
MAX_LOG_ROWS = 60


# =========================================================
# Theme + Boot sequence + Trust Flow animation (client side)
# =========================================================
LAIN_HEAD = """
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #07070c; --panel: rgba(16,16,26,.85); --text: #e8e8f0; --muted: #8d8da6;
    --rose: #ff4d7d; --sky: #7fd8ff; --sand: #ffd27a; --line: #2a2a3d;
  }
  html, body, .nicegui-content {
    background: var(--bg) !important; color: var(--text);
    font-family: 'Share Tech Mono', ui-monospace, monospace !important; font-size: 15px;
  }
  body::after {
    content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 9998;
    background: repeating-linear-gradient(0deg, rgba(255,255,255,.012) 0 1px, transparent 1px 3px);
  }
  .q-header { background: #0b0b14 !important; border-bottom: 1px solid var(--line) !important; }
  .hk-card { background: var(--panel) !important; border: 1px solid var(--line) !important; border-radius: 2px !important; }
  .hk-blocked { border-color: var(--rose) !important; }
  .hk-title { letter-spacing: .08em; animation: lain-glitch 7s infinite; }
  @keyframes lain-glitch {
    0%, 91%, 100% { text-shadow: none; transform: none; }
    92% { text-shadow: 2px 0 var(--rose), -2px 0 var(--sky); transform: translateX(2px); }
    94% { text-shadow: -2px 0 var(--rose), 2px 0 var(--sky); transform: translateX(-2px); }
    96% { text-shadow: none; transform: none; }
  }
  .hk-cursor::after { content: "_"; color: var(--rose); animation: hk-blink 1s steps(2) infinite; }
  @keyframes hk-blink { 50% { opacity: 0; } }
  .hk-glow-cyan { color: var(--sky); }
  .hk-glow-amber { color: var(--sand); }
  .hk-glow-danger { color: var(--rose); }
  .hk-log { background: #050509 !important; border: 1px solid var(--line) !important; }
  .hk-row { border-bottom: 1px solid var(--line); }
  #zt-flow { width: 100%; height: 220px; display: block; }
</style>
<script>
(function () {
  // ---------- Boot sequence overlay ----------
  function boot() {
    const o = document.createElement('div');
    o.id = 'zt-boot';
    o.style.cssText = 'position:fixed;inset:0;background:#07070c;color:#7fd8ff;' +
      'font:15px "Share Tech Mono",monospace;padding:48px;z-index:99999;white-space:pre;' +
      'transition:opacity .8s;cursor:pointer';
    document.body.appendChild(o);
    const lines = [
      'RP2350 // ZERO_TRUST_NODE',
      '',
      '[ OK ] TRNG entropy pool ............ READY',
      '[ OK ] SHA-256 HMAC engine .......... READY',
      '[ OK ] verifier.py loaded ........... READY',
      '[ OK ] sequence guards (SEQ/CMD_SEQ). ARMED',
      '',
      'trust boundary established. click to continue.'
    ];
    let i = 0;
    const timer = setInterval(() => {
      if (i < lines.length) { o.textContent += lines[i++] + '\\n'; return; }
      clearInterval(timer);
      setTimeout(() => dismiss(), 900);
    }, 280);
    function dismiss() {
      if (!o.isConnected) return;
      o.style.opacity = 0;
      setTimeout(() => o.remove(), 800);
    }
    o.onclick = dismiss;
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();

  // ---------- Trust Flow animation ----------
  const SPEED = 0.00055;          // progress per ms
  const particles = [];
  const glow = { up: 0, down: 0 };
  let gateFlash = 0, gateColor = '#ffd27a';
  window.ztFx = function (e) {
    particles.push({ dir: e.dir, ok: e.ok, t: 0, shards: null, life: 0 });
  };

  function drawNode(g, x, y, label, amount, color) {
    const r = 26 + amount * 6;
    g.beginPath(); g.arc(x, y, r, 0, Math.PI * 2);
    g.fillStyle = 'rgba(127,216,255,' + (0.05 + amount * 0.25) + ')'; g.fill();
    g.lineWidth = 2; g.strokeStyle = color; g.stroke();
    g.fillStyle = '#e8e8f0'; g.font = '12px "Share Tech Mono", monospace';
    g.textAlign = 'center'; g.fillText(label, x, y + 46);
  }

  function draw(g, w, h, dt) {
    g.clearRect(0, 0, w, h);
    const L = 90, R = w - 90, mid = w / 2, cy = h / 2;

    // subtle grid
    g.strokeStyle = 'rgba(127,216,255,0.05)'; g.lineWidth = 1;
    for (let x = 0; x < w; x += 32) { g.beginPath(); g.moveTo(x, 0); g.lineTo(x, h); g.stroke(); }
    for (let y = 0; y < h; y += 32) { g.beginPath(); g.moveTo(0, y); g.lineTo(w, y); g.stroke(); }

    // rail
    g.setLineDash([4, 6]); g.strokeStyle = '#2a2a3d';
    g.beginPath(); g.moveTo(L, cy); g.lineTo(R, cy); g.stroke(); g.setLineDash([]);

    // verifier gate
    if (gateFlash > 0) gateFlash = Math.max(0, gateFlash - dt * 0.003);
    g.strokeStyle = gateFlash > 0 ? gateColor : '#ffd27a';
    g.lineWidth = 2 + gateFlash * 3;
    g.beginPath(); g.moveTo(mid, cy - h * 0.38); g.lineTo(mid, cy + h * 0.38); g.stroke();
    g.fillStyle = '#8d8da6'; g.font = '11px "Share Tech Mono", monospace'; g.textAlign = 'center';
    g.fillText('VERIFIER GATE', mid, cy - h * 0.42);

    // nodes
    glow.up = Math.max(0, glow.up - dt * 0.002);
    glow.down = Math.max(0, glow.down - dt * 0.002);
    drawNode(g, L, cy, 'RP2350 NODE', glow.down, '#7fd8ff');
    drawNode(g, R, cy, 'HOST', glow.up, '#7fd8ff');

    // packets
    for (let i = particles.length - 1; i >= 0; i--) {
      const p = particles[i];
      if (p.shards) {
        p.life -= dt;
        g.globalAlpha = Math.max(0, p.life / 700);
        for (const s of p.shards) {
          s.x += s.vx * dt * 0.06; s.y += s.vy * dt * 0.06; s.vy += 0.02 * dt * 0.06;
          g.fillStyle = '#ff4d7d';
          g.fillRect(s.x, s.y, 4, 2);
        }
        g.globalAlpha = 1;
        if (p.life <= 0) particles.splice(i, 1);
        continue;
      }

      p.t += dt * SPEED;
      const sx = p.dir === 'up' ? L : R;
      const ex = p.dir === 'up' ? R : L;

      // blocked packets stop at the gate and shatter
      if (!p.ok && p.t >= 0.5) {
        p.shards = [];
        for (let k = 0; k < 14; k++) {
          p.shards.push({ x: mid, y: cy, vx: (Math.random() - 0.5) * 14, vy: (Math.random() - 1.2) * 10 });
        }
        p.life = 700;
        gateFlash = 1; gateColor = '#ff4d7d';
        continue;
      }
      if (p.ok && p.t >= 0.5 && !p.crossed) {
        p.crossed = true; gateFlash = 1; gateColor = '#7fd8ff';
      }

      const t = Math.min(p.t, 1);
      const x = sx + (ex - sx) * t;
      const color = p.ok ? '#7fd8ff' : '#ff4d7d';
      const label = p.ok ? 'VALID' : 'DROP';
      g.fillStyle = 'rgba(0,0,0,0.6)';
      g.strokeStyle = color; g.lineWidth = 1.5;
      g.beginPath(); g.roundRect(x - 34, cy - 12, 68, 24, 3); g.fill(); g.stroke();
      g.fillStyle = color; g.font = '12px "Share Tech Mono", monospace'; g.textAlign = 'center';
      g.fillText(label, x, cy + 4);

      if (p.t >= 1) {
        if (p.dir === 'up') glow.up = 1; else glow.down = 1;
        particles.splice(i, 1);
      }
    }
  }

  let last = performance.now();
  function loop(now) {
    const c = document.getElementById('zt-flow');
    if (c) {
      const dpr = window.devicePixelRatio || 1;
      const w = c.clientWidth, h = c.clientHeight;
      if (c.width !== Math.floor(w * dpr) || c.height !== Math.floor(h * dpr)) {
        c.width = Math.floor(w * dpr); c.height = Math.floor(h * dpr);
      }
      const g = c.getContext('2d');
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw(g, w, h, Math.min(50, now - last));
    }
    last = now;
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
})();
</script>
"""


class VirtualPicoSerial:
    """In-memory serial endpoint emulating main.c command verification when Demo Simulator is active."""

    def __init__(self, on_device_reply):
        self.on_device_reply = on_device_reply
        self.sim_seq = 1
        self.sim_last_cmd_seq = 0
        self.sim_mode = "NORMAL"

    def write(self, data: bytes):
        line = data.decode("utf-8", errors="ignore").strip()
        if not line.startswith("CMD_SEQ:"):
            return

        if "|HMAC:" not in line:
            self.on_device_reply("CMD_REJECTED|REASON:MISSING_HMAC")
            return

        payload, recv_hex = line.split("|HMAC:", 1)

        # Mirror main.c hex_to_bytes() validation (must be 64 valid hex characters)
        if len(recv_hex) != 64 or any(c not in "0123456789abcdefABCDEF" for c in recv_hex):
            self.on_device_reply("CMD_REJECTED|REASON:BAD_HMAC_HEX")
            return

        expected_hex = hmac.new(
            verifier.SECRET_KEY, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(recv_hex.lower(), expected_hex):
            self.on_device_reply("CMD_REJECTED|REASON:INVALID_HMAC_TAMPERING")
            return

        try:
            seq_token = payload.split("|")[0]
            seq_num = int(seq_token.split(":")[1])
        except Exception:
            self.on_device_reply("CMD_REJECTED|REASON:BAD_SEQ_FORMAT")
            return

        if seq_num <= self.sim_last_cmd_seq:
            self.on_device_reply(
                f"CMD_REJECTED|REASON:CMD_REPLAY|SEQ:{seq_num}|LAST:{self.sim_last_cmd_seq}"
            )
            return

        self.sim_last_cmd_seq = seq_num
        cmd_val = payload.split("|CMD:", 1)[1] if "|CMD:" in payload else "UNKNOWN"

        if cmd_val.startswith("SET_MODE="):
            self.sim_mode = cmd_val[9:24]
        elif cmd_val == "SYNC_SEQ":
            self.sim_seq = 1

        self.on_device_reply(f"CMD_EXEC|SEQ:{seq_num}|CMD:{cmd_val}|MODE:{self.sim_mode}")

    def flush(self):
        pass

    def generate_telemetry_frame(self) -> str:
        nonce = secrets.token_hex(4).upper()
        temp = 24.0 + (int(nonce, 16) % 200) * 0.05
        payload = f"SEQ:{self.sim_seq}|NONCE:{nonce}|TEMP:{temp:.2f}|MODE:{self.sim_mode}"
        mac_hex = hmac.new(
            verifier.SECRET_KEY, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        hw_us = random.randint(27, 36)
        sw_us = random.randint(123, 134)
        self.sim_seq += 1
        return f"{payload}|HW_US:{hw_us}|SW_US:{sw_us}|HMAC:{mac_hex}"


class DashboardController:
    """Bridges NiceGUI frontend with verifier.py cryptographic verification and serial I/O."""

    def __init__(self):
        self.ser = None
        self.serial_lock = threading.Lock()
        self.rx_queue = queue.Queue()
        self.running = False
        self.reader_thread = None

        self.sim_enabled = False
        self.sim_serial = VirtualPicoSerial(self.rx_queue.put)

        self.current_mode = "NORMAL"
        self.latest_temp = "-- °C"
        self.latest_nonce = "--------"
        self.latest_hmac = "Waiting for frame..."
        self.accepted_count = 0
        self.blocked_count = 0
        self.latest_hw_us = 0
        self.latest_sw_us = 0
        self.hide_routine_telemetry = False

        self.pending_tx_attacker = None
        self.pending_rx_attacker = None
        self.last_block_sender = "None"
        self.last_block_reason = "No attacks detected"
        self.last_block_next_state = "Normal Zero-Trust operation"

        self.chart_labels = []
        self.hw_history = []
        self.sw_history = []
        self.event_logs = []

        # Animation events consumed by the Trust Flow canvas
        self.fx_queue = []

    # ---------------------------------------------------------
    # Serial Port Management
    # ---------------------------------------------------------
    def connect(self, port: str) -> tuple[bool, str]:
        if self.running:
            return True, f"Already connected to {port}"
        try:
            self.ser = serial.Serial(port, verifier.BAUD, timeout=0.2)
            self.running = True
            self.sim_enabled = False
            self.reader_thread = threading.Thread(target=self._serial_read_loop, daemon=True)
            self.reader_thread.start()
            self.add_log("System", "SYSTEM", "CONNECTED", f"Listening on {port} at {verifier.BAUD} baud")
            return True, f"Connected to {port}"
        except Exception as exc:
            self.ser = None
            self.running = False
            return False, f"Connection failed: {exc}"

    def disconnect(self):
        self.running = False
        if self.reader_thread and self.reader_thread.is_alive():
            self.reader_thread.join(timeout=0.5)
        with self.serial_lock:
            if self.ser and self.ser.is_open:
                self.ser.close()
            self.ser = None
        self.add_log("System", "SYSTEM", "DISCONNECTED", "Serial link closed")

    def _serial_read_loop(self):
        while self.running and self.ser:
            try:
                raw = self.ser.readline()
                if raw:
                    line = raw.decode("utf-8", errors="ignore").strip()
                    if line:
                        self.rx_queue.put(line)
            except Exception as exc:
                self.rx_queue.put(f"__SERIAL_ERROR__:{exc}")
                break

    def _active_transport(self):
        if self.running and self.ser and self.ser.is_open:
            return self.ser
        if self.sim_enabled:
            return self.sim_serial
        return None

    def send_wire(self, wire: str) -> bool:
        transport = self._active_transport()
        if transport is None:
            self.add_log(
                "Host Controller", "HOST → PICO", "ERROR",
                "No active link: Connect hardware or enable Demo Simulator",
            )
            return False
        with self.serial_lock:
            transport.write(wire.encode("utf-8"))
            transport.flush()
        return True

    def reset_session(self):
        verifier.last_seq = 0
        verifier.cmd_seq = 0
        verifier.last_valid_packet = None
        verifier.last_signed_cmd_wire = None
        self.sim_serial = VirtualPicoSerial(self.rx_queue.put)
        self.accepted_count = 0
        self.blocked_count = 0
        self.latest_hw_us = 0
        self.latest_sw_us = 0
        self.pending_tx_attacker = None
        self.pending_rx_attacker = None
        self.last_block_sender = "None"
        self.last_block_reason = "No attacks detected"
        self.last_block_next_state = "Normal Zero-Trust operation"
        self.chart_labels.clear()
        self.hw_history.clear()
        self.sw_history.clear()
        self.add_log("System", "SYSTEM", "RESET", "Session counters (SEQ / CMD_SEQ) reset to 0")

    # ---------------------------------------------------------
    # Frame Processing via verifier.py
    # ---------------------------------------------------------
    def process_line(self, line: str):
        if line.startswith("__SERIAL_ERROR__:"):
            err = line.split(":", 1)[1]
            self.disconnect()
            self.add_log("System", "SYSTEM", "ERROR", f"Serial error: {err}")
            return

        if line.startswith("CMD_EXEC"):
            if "|MODE:" in line:
                self.current_mode = line.split("|MODE:", 1)[1].split("|")[0]
            next_state = f"Command Executed • Active Mode: {self.current_mode}"
            self.add_log("RP2350 Node", "PICO REPLY", "CMD_EXEC", line, next_state=next_state)
            return

        if line.startswith("CMD_REJECTED"):
            self.blocked_count += 1
            reason = line.split("REASON:", 1)[1] if "REASON:" in line else line
            attacker = self.pending_tx_attacker or "External / Rogue Host → Pico"
            self.pending_tx_attacker = None
            next_state = f"Command Dropped by RP2350 • Mode stays {self.current_mode} • Action Blocked"

            self.last_block_sender = attacker
            self.last_block_reason = reason
            self.last_block_next_state = next_state

            self.add_log(attacker, "PICO REPLY", "BLOCKED", line, reason=reason, next_state=next_state)
            return

        if not line.startswith("SEQ:"):
            self.add_log("RP2350 Node", "PICO → HOST", "INFO", line)
            return

        ok, status_msg = verifier.verify_packet(line)

        if not ok and "REPLAY ATTACK" in status_msg and line.startswith("SEQ:1|"):
            transport = self._active_transport()
            if transport is not None:
                with self.serial_lock:
                    verifier.cmd_seq = verifier.send_sync_seq(transport, verifier.cmd_seq)
                self.add_log(
                    "Host Controller", "HOST → PICO", "SYNC_SEQ",
                    f"Node reboot detected; sent SYNC_SEQ (#{verifier.cmd_seq})",
                    next_state="Telemetry SEQ counter resynchronized",
                )
                ok, status_msg = verifier.verify_packet(line)

        if ok:
            verifier.last_valid_packet = line
            self.accepted_count += 1
            self._extract_metrics(line)
            self.add_log("RP2350 Node", "PICO → HOST", "ACCEPTED", status_msg)
        else:
            self.blocked_count += 1
            reason = (
                status_msg.split("[", 1)[1].split("]", 1)[0]
                if "[" in status_msg and "]" in status_msg
                else status_msg
            )
            attacker = self.pending_rx_attacker or "MITM / Unauthenticated Stream → Host"
            self.pending_rx_attacker = None
            next_state = (
                f"Packet Dropped by Host • Valid SEQ stays #{verifier.last_seq} • Temp stays {self.latest_temp}"
            )

            self.last_block_sender = attacker
            self.last_block_reason = reason
            self.last_block_next_state = next_state

            self.add_log(
                attacker, "HOST VERIFIER", "BLOCKED", status_msg,
                reason=reason, next_state=next_state,
            )

    def _extract_metrics(self, valid_line: str):
        payload, meta_info, seq_val, recv_hmac = verifier.parse_packet(valid_line)
        self.latest_hmac = recv_hmac

        for token in payload.split("|"):
            if token.startswith("NONCE:"):
                self.latest_nonce = token.split(":", 1)[1]
            elif token.startswith("TEMP:"):
                self.latest_temp = f"{token.split(':', 1)[1]} °C"
            elif token.startswith("MODE:"):
                self.current_mode = token.split(":", 1)[1]

        hw_us, sw_us = 0, 0
        for token in meta_info.split("|"):
            if token.startswith("HW_US:"):
                hw_us = int(token.split(":", 1)[1])
            elif token.startswith("SW_US:"):
                sw_us = int(token.split(":", 1)[1])

        self.latest_hw_us = hw_us
        self.latest_sw_us = sw_us
        self.chart_labels.append(f"#{seq_val}")
        self.hw_history.append(hw_us)
        self.sw_history.append(sw_us)

        if len(self.chart_labels) > MAX_CHART_POINTS:
            self.chart_labels.pop(0)
            self.hw_history.pop(0)
            self.sw_history.pop(0)

    # ---------------------------------------------------------
    # Command & Attack Simulations (Reusing verifier.py)
    # ---------------------------------------------------------
    def send_signed_command(self, cmd_text: str):
        verifier.cmd_seq += 1
        wire = verifier.sign_command(verifier.cmd_seq, cmd_text)
        verifier.last_signed_cmd_wire = wire
        if self.send_wire(wire):
            self.add_log(
                "Host Controller", "HOST → PICO", "SIGNED_CMD",
                f"Sent CMD #{verifier.cmd_seq}: {cmd_text}",
            )

    def simulate_cmd_tamper(self):
        verifier.cmd_seq += 1
        legit_wire = verifier.sign_command(verifier.cmd_seq, "SET_MODE=SAFE")
        tampered_wire = legit_wire.replace("CMD:SET_MODE=SAFE", "CMD:SET_MODE=UNLOCK_ALL")
        self.pending_tx_attacker = "Attacker (CMD Tamper Sim) → Pico"
        if self.send_wire(tampered_wire):
            self.add_log(
                self.pending_tx_attacker, "HOST → PICO", "SIM_TAMPER",
                f"Injected altered command (CMD_SEQ:{verifier.cmd_seq} -> UNLOCK_ALL with old HMAC)",
            )

    def simulate_cmd_replay(self) -> bool:
        if not verifier.last_signed_cmd_wire:
            return False
        self.pending_tx_attacker = "Attacker (CMD Replay Sim) → Pico"
        if self.send_wire(verifier.last_signed_cmd_wire):
            self.add_log(
                self.pending_tx_attacker, "HOST → PICO", "SIM_REPLAY",
                f"Replaying previous signed command: {verifier.last_signed_cmd_wire.strip()[:60]}...",
            )
        return True

    def simulate_telemetry_tamper(self) -> bool:
        if not verifier.last_valid_packet:
            return False
        parts = verifier.last_valid_packet.split("|")
        parts[2] = "TEMP:99.99"
        forged_frame = "|".join(parts)
        self.pending_rx_attacker = "Attacker (MITM Telemetry Sim) → Host"
        self.add_log(
            self.pending_rx_attacker, "HOST VERIFIER", "RX_TAMPER",
            "Feeding modified telemetry (TEMP:99.99) into verifier.py",
        )
        self.process_line(forged_frame)
        return True

    def simulate_telemetry_replay(self) -> bool:
        if not verifier.last_valid_packet:
            return False
        self.pending_rx_attacker = "Attacker (Replay Telemetry Sim) → Host"
        self.add_log(
            self.pending_rx_attacker, "HOST VERIFIER", "RX_REPLAY",
            "Replaying captured telemetry frame into verifier.py",
        )
        self.process_line(verifier.last_valid_packet)
        return True

    def simulate_missing_hmac(self):
        next_seq = verifier.cmd_seq + 1
        nonce_hex = secrets.token_hex(4).upper()
        wire = f"CMD_SEQ:{next_seq}|NONCE:{nonce_hex}|CMD:SET_MODE=UNLOCK_ALL\n"
        self.pending_tx_attacker = "Attacker (Unsigned Frame Sim) → Pico"
        if self.send_wire(wire):
            self.add_log(
                self.pending_tx_attacker, "HOST → PICO", "SIM_NO_HMAC",
                f"Sent unsigned command without |HMAC: field (CMD_SEQ:{next_seq})",
            )

    def simulate_bad_hmac_hex(self):
        next_seq = verifier.cmd_seq + 1
        nonce_hex = secrets.token_hex(4).upper()
        wire = f"CMD_SEQ:{next_seq}|NONCE:{nonce_hex}|CMD:SET_MODE=SAFE|HMAC:1234INVALIDHEX\n"
        self.pending_tx_attacker = "Attacker (Malformed Hex Sim) → Pico"
        if self.send_wire(wire):
            self.add_log(
                self.pending_tx_attacker, "HOST → PICO", "SIM_BAD_HEX",
                f"Sent command with invalid/non-64-char hex HMAC (CMD_SEQ:{next_seq})",
            )

    def simulate_malformed_telemetry(self):
        corrupted_frame = "SEQ:999|NONCE:DEAD|BROKEN_TELEMETRY_FRAME"
        self.pending_rx_attacker = "Attacker (Corrupt Frame Sim) → Host"
        self.add_log(
            self.pending_rx_attacker, "HOST VERIFIER", "MALFORMED_RX",
            "Feeding truncated/malformed frame into verifier.py",
        )
        self.process_line(corrupted_frame)

    # ---------------------------------------------------------
    # Logging + animation events
    # ---------------------------------------------------------
    def _queue_fx(self, direction: str, status: str):
        """Maps log events to packet animations in the Trust Flow canvas."""
        if status == "SIGNED_CMD":
            self.fx_queue.append({"dir": "down", "ok": True})
        elif status.startswith("SIM_"):
            self.fx_queue.append({"dir": "down", "ok": False})
        elif status == "ACCEPTED":
            self.fx_queue.append({"dir": "up", "ok": True})
        elif status == "BLOCKED" and direction == "HOST VERIFIER":
            self.fx_queue.append({"dir": "up", "ok": False})

    def add_log(
        self,
        sender: str,
        direction: str,
        status: str,
        detail: str,
        reason: str = "",
        next_state: str = "",
    ):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.event_logs.insert(
            0,
            {
                "time": ts,
                "sender": sender,
                "direction": direction,
                "status": status,
                "detail": detail,
                "reason": reason,
                "next_state": next_state,
            },
        )
        if len(self.event_logs) > MAX_LOG_ROWS:
            self.event_logs.pop()
        self._queue_fx(direction, status)


# =========================================================
# NiceGUI Web Interface
# =========================================================
ctrl = DashboardController()


def threat_level(blocked: int) -> tuple[str, str]:
    if blocked == 0:
        return "LOW", "#7fd8ff"
    if blocked < 5:
        return "ELEVATED", "#ffd27a"
    return "CRITICAL", "#ff4d7d"


@ui.page("/")
def index_page():
    ui.add_head_html(LAIN_HEAD)
    ui.dark_mode().enable()
    ui.colors(
        primary="#7fd8ff",
        secondary="#8d8da6",
        accent="#ff4d7d",
        negative="#ff4d7d",
        warning="#ffd27a",
        positive="#7fd8ff",
    )

    # Header
    with ui.header().classes("px-6 py-3 items-center justify-between"):
        with ui.row().classes("items-center gap-3"):
            ui.icon("terminal", size="md").classes("hk-glow-cyan")
            with ui.column().classes("gap-0"):
                ui.label("> RP2350 // ZERO_TRUST_NODE").classes("text-lg font-bold hk-title hk-cursor")
                ui.label("verifier.py | Hardware TRNG & SHA-256 HMAC Authentication").classes(
                    "text-xs text-slate-400"
                )

        with ui.row().classes("items-center gap-3"):
            status_badge = ui.badge("DISCONNECTED", color="red").classes("px-3 py-1 font-mono text-xs")
            port_input = ui.input(value=verifier.PORT, placeholder="/dev/ttyACM0").props(
                "dense outlined dark"
            ).classes("w-40 font-mono text-xs")

            def on_connect_click():
                if ctrl.running:
                    ctrl.disconnect()
                    connect_btn.set_text("Connect")
                    connect_btn.props("color=primary")
                    ui.notify("Disconnected from serial port", type="info")
                else:
                    ok, msg = ctrl.connect(port_input.value.strip())
                    if ok:
                        sim_switch.set_value(False)
                        connect_btn.set_text("Disconnect")
                        connect_btn.props("color=negative")
                        ui.notify(msg, type="positive")
                    else:
                        ui.notify(msg, type="negative")

            connect_btn = ui.button("Connect", on_click=on_connect_click, icon="usb").props("dense color=primary")

            def on_sim_change(e):
                if e.value and ctrl.running:
                    ctrl.disconnect()
                    connect_btn.set_text("Connect")
                    connect_btn.props("color=primary")
                ctrl.sim_enabled = e.value
                if e.value:
                    ctrl.add_log("System", "SYSTEM", "SIMULATOR", "Demo Simulator enabled (virtual RP2350 active)")

            sim_switch = ui.switch("Demo Simulator", on_change=on_sim_change).classes("text-xs hk-glow-cyan")
            ui.button("Reset", icon="restart_alt", on_click=ctrl.reset_session).props("flat dense color=secondary")

    with ui.column().classes("w-full max-w-7xl mx-auto p-6 gap-6"):
        # Row 1: KPI cards
        with ui.grid(columns=4).classes("w-full gap-4"):
            with ui.card().classes("hk-card p-4"):
                ui.label("NODE MODE & TEMP").classes("text-xs font-semibold hk-glow-cyan tracking-wider")
                with ui.row().classes("items-baseline justify-between w-full mt-2"):
                    temp_label = ui.label("-- °C").classes("text-2xl font-bold hk-glow-cyan font-mono")
                    mode_badge = ui.badge("NORMAL", color="emerald").classes("font-mono")

            with ui.card().classes("hk-card p-4"):
                ui.label("TELEMETRY SEQ (PICO → HOST)").classes("text-xs font-semibold hk-glow-cyan tracking-wider")
                with ui.row().classes("items-baseline justify-between w-full mt-2"):
                    seq_label = ui.label("0").classes("text-2xl font-bold text-white font-mono")
                    accepted_label = ui.label("Accepted: 0").classes("text-xs hk-glow-cyan font-mono")

            with ui.card().classes("hk-card p-4"):
                ui.label("COMMAND SEQ (HOST → PICO)").classes("text-xs font-semibold hk-glow-cyan tracking-wider")
                with ui.row().classes("items-baseline justify-between w-full mt-2"):
                    cmd_seq_label = ui.label("0").classes("text-2xl font-bold text-white font-mono")
                    blocked_label = ui.label("Blocked: 0").classes("text-xs hk-glow-danger font-mono")
                threat_label = ui.label("THREAT: LOW").classes("text-xs font-bold font-mono mt-1 hk-glow-cyan")

            with ui.card().classes("hk-card p-4"):
                ui.label("HW SHA-256 SPEEDUP").classes("text-xs font-semibold hk-glow-cyan tracking-wider")
                with ui.row().classes("items-baseline justify-between w-full mt-2"):
                    speedup_label = ui.label("-- x").classes("text-2xl font-bold hk-glow-amber font-mono")
                    latency_sub_label = ui.label("HW: --µs | SW: --µs").classes("text-xs text-slate-400 font-mono")

        # Row 2: Live Trust Flow (the main innovation)
        with ui.card().classes("w-full hk-card p-4"):
            with ui.row().classes("w-full items-center justify-between mb-1"):
                ui.label("> Live Trust Flow").classes("text-sm font-bold hk-glow-cyan")
                ui.label("every frame crosses the gate; forged frames shatter").classes(
                    "text-xs text-slate-400"
                )
            ui.element("canvas").props('id=zt-flow')

        # Row 3: Latency chart & command / attack controls
        with ui.grid(columns=12).classes("w-full gap-4"):
            with ui.card().classes("col-span-7 hk-card p-4"):
                with ui.row().classes("w-full items-center justify-between mb-2"):
                    ui.label("HMAC-SHA256 Execution Latency: Hardware vs. Software (µs)").classes(
                        "text-sm font-bold hk-glow-cyan"
                    )
                    ui.badge("pico_sha256 vs C Software", color="slate").classes("text-xs font-mono")

                latency_chart = ui.echart(
                    {
                        "backgroundColor": "transparent",
                        "tooltip": {"trigger": "axis"},
                        "legend": {"data": ["Hardware (HW_US)", "Software (SW_US)"], "textStyle": {"color": "#e8e8f0"}},
                        "grid": {"left": "8%", "right": "4%", "bottom": "12%", "top": "18%"},
                        "xAxis": {"type": "category", "data": [], "axisLabel": {"color": "#8d8da6"}},
                        "yAxis": {
                            "type": "value",
                            "name": "µs",
                            "nameTextStyle": {"color": "#8d8da6"},
                            "axisLabel": {"color": "#8d8da6"},
                            "splitLine": {"lineStyle": {"color": "#2a2a3d"}},
                        },
                        "series": [
                            {"name": "Hardware (HW_US)", "type": "bar", "data": [], "itemStyle": {"color": "#7fd8ff"}},
                            {"name": "Software (SW_US)", "type": "bar", "data": [], "itemStyle": {"color": "#ffd27a"}},
                        ],
                    }
                ).classes("w-full h-64")

            with ui.card().classes("col-span-5 hk-card p-4 justify-between"):
                with ui.column().classes("w-full gap-3"):
                    ui.label("> Signed Command Execution (Host → Pico)").classes("text-sm font-bold hk-glow-cyan")
                    with ui.row().classes("w-full items-center gap-2"):
                        mode_select = ui.select(
                            ["NORMAL", "SAFE", "AUDIT", "LOCKDOWN"], value="SAFE", label="Target Mode"
                        ).props("dense outlined dark").classes("flex-grow font-mono")
                        ui.button(
                            "Send Signed CMD",
                            icon="send",
                            on_click=lambda: ctrl.send_signed_command(f"SET_MODE={mode_select.value}"),
                        ).props("color=accent")

                    ui.button(
                        "Send Reboot Counter Sync (SYNC_SEQ)",
                        icon="sync",
                        on_click=lambda: ctrl.send_signed_command("SYNC_SEQ"),
                    ).props("outline color=primary").classes("w-full text-xs")

                    ui.separator().classes("my-1 bg-slate-800")
                    ui.label("> Zero-Trust Attack Simulations").classes("text-sm font-bold hk-glow-danger")

                    with ui.grid(columns=2).classes("w-full gap-2"):
                        ui.button("Tamper Command", icon="gpp_bad", on_click=ctrl.simulate_cmd_tamper).props(
                            "outline color=negative"
                        ).classes("text-xs")

                        def handle_cmd_replay():
                            if not ctrl.simulate_cmd_replay():
                                ui.notify("Send a valid signed command first!", type="warning")

                        ui.button("Replay Command", icon="history", on_click=handle_cmd_replay).props(
                            "outline color=warning"
                        ).classes("text-xs")

                        def handle_rx_tamper():
                            if not ctrl.simulate_telemetry_tamper():
                                ui.notify("Wait for at least one telemetry packet first!", type="warning")

                        ui.button("Tamper Telemetry", icon="warning", on_click=handle_rx_tamper).props(
                            "outline color=negative"
                        ).classes("text-xs")

                        def handle_rx_replay():
                            if not ctrl.simulate_telemetry_replay():
                                ui.notify("Wait for at least one telemetry packet first!", type="warning")

                        ui.button("Replay Telemetry", icon="replay", on_click=handle_rx_replay).props(
                            "outline color=warning"
                        ).classes("text-xs")

                        ui.button("Missing HMAC", icon="no_encryption", on_click=ctrl.simulate_missing_hmac).props(
                            "outline color=negative"
                        ).classes("text-xs")

                        ui.button("Bad HMAC Hex", icon="broken_image", on_click=ctrl.simulate_bad_hmac_hex).props(
                            "outline color=negative"
                        ).classes("text-xs")

                        ui.button(
                            "Malformed Frame", icon="error_outline", on_click=ctrl.simulate_malformed_telemetry
                        ).props("outline color=warning").classes("col-span-2 text-xs")

        # Row 4: Inspector & latest block
        with ui.grid(columns=12).classes("w-full gap-4"):
            with ui.card().classes("col-span-6 hk-card p-4"):
                ui.label("> Latest Verified Frame Inspector").classes("text-xs font-bold hk-glow-cyan uppercase mb-2")
                with ui.column().classes("w-full gap-2 font-mono text-xs"):
                    insp_nonce = ui.badge("TRNG NONCE: --------", color="slate").classes("px-2 py-1")
                    insp_hmac = ui.label("HMAC-SHA256: Waiting for frame...").classes(
                        "hk-glow-cyan bg-black px-3 py-1 rounded border border-slate-800 break-all"
                    )

            with ui.card().classes("col-span-6 hk-card hk-blocked p-4"):
                ui.label("> Latest Blocked Attack & Post-Block Next State").classes(
                    "text-xs font-bold hk-glow-danger uppercase mb-2"
                )
                with ui.column().classes("w-full gap-1.5 font-mono text-xs"):
                    block_sender_label = ui.label("Sender: None").classes("hk-glow-amber")
                    block_reason_label = ui.label("Block Reason: No attacks detected").classes("hk-glow-danger font-bold")
                    block_state_label = ui.label("Next State: Normal Zero-Trust operation").classes("hk-glow-cyan")

        # Row 5: Event log
        with ui.card().classes("w-full hk-card p-4"):
            with ui.row().classes("w-full items-center justify-between mb-2"):
                ui.label("> Live Security Event & Verification Log").classes("text-sm font-bold hk-glow-cyan")
                with ui.row().classes("items-center gap-3"):
                    ui.switch(
                        "Hide Normal Telemetry",
                        value=ctrl.hide_routine_telemetry,
                        on_change=lambda e: setattr(ctrl, "hide_routine_telemetry", e.value),
                    ).classes("text-xs hk-glow-cyan")
                    ui.button("Clear Log", icon="delete_sweep", on_click=lambda: ctrl.event_logs.clear()).props(
                        "flat dense color=secondary"
                    ).classes("text-xs")

            log_container = ui.column().classes(
                "w-full h-72 overflow-y-auto hk-log rounded p-3 gap-1.5 font-mono text-xs"
            )

    # ---------------------------------------------------------
    # Periodic timers
    # ---------------------------------------------------------
    def refresh_ui():
        updated = False
        while not ctrl.rx_queue.empty():
            ctrl.process_line(ctrl.rx_queue.get_nowait())
            updated = True

        # Push pending packet animations to the browser
        while ctrl.fx_queue:
            event = ctrl.fx_queue.pop(0)
            ui.run_javascript(f"window.ztFx({json.dumps(event)})")

        if ctrl.running:
            status_badge.set_text("LIVE HARDWARE")
            status_badge.props("color=emerald")
        elif ctrl.sim_enabled:
            status_badge.set_text("SIMULATOR")
            status_badge.props("color=amber")
        else:
            status_badge.set_text("DISCONNECTED")
            status_badge.props("color=red")

        temp_label.set_text(ctrl.latest_temp)
        mode_badge.set_text(ctrl.current_mode)
        seq_label.set_text(str(verifier.last_seq))
        accepted_label.set_text(f"Accepted: {ctrl.accepted_count}")
        cmd_seq_label.set_text(str(verifier.cmd_seq))
        blocked_label.set_text(f"Blocked: {ctrl.blocked_count}")

        level, color = threat_level(ctrl.blocked_count)
        threat_label.set_text(f"THREAT: {level}")
        threat_label.style(f"color: {color};")

        if ctrl.latest_hw_us > 0 and ctrl.latest_sw_us > 0:
            ratio = ctrl.latest_sw_us / ctrl.latest_hw_us
            speedup_label.set_text(f"{ratio:.1f}x")
            latency_sub_label.set_text(f"HW: {ctrl.latest_hw_us}µs | SW: {ctrl.latest_sw_us}µs")
        else:
            speedup_label.set_text("-- x")
            latency_sub_label.set_text("HW: --µs | SW: --µs")

        insp_nonce.set_text(f"TRNG NONCE: {ctrl.latest_nonce}")
        insp_hmac.set_text(f"HMAC-SHA256: {ctrl.latest_hmac}")

        block_sender_label.set_text(f"Sender: {ctrl.last_block_sender}")
        block_reason_label.set_text(f"Block Reason: {ctrl.last_block_reason}")
        block_state_label.set_text(f"Next State: {ctrl.last_block_next_state}")

        if updated:
            latency_chart.options["xAxis"]["data"] = list(ctrl.chart_labels)
            latency_chart.options["series"][0]["data"] = list(ctrl.hw_history)
            latency_chart.options["series"][1]["data"] = list(ctrl.sw_history)
            latency_chart.update()

        visible_logs = (
            [e for e in ctrl.event_logs if e["status"] != "ACCEPTED"]
            if ctrl.hide_routine_telemetry
            else ctrl.event_logs
        )

        log_container.clear()
        with log_container:
            for entry in visible_logs[:35]:
                st = entry["status"]
                if st in ("ACCEPTED", "CMD_EXEC", "CONNECTED"):
                    color_cls = "hk-glow-cyan"
                elif st in ("BLOCKED", "ERROR"):
                    color_cls = "hk-glow-danger font-bold"
                elif "TAMPER" in st or "REPLAY" in st or "HMAC" in st or "MALFORMED" in st or st.startswith("SIM_"):
                    color_cls = "hk-glow-amber"
                else:
                    color_cls = "text-slate-300"

                with ui.column().classes("w-full hk-row pb-1.5 gap-0.5"):
                    with ui.row().classes("w-full items-start gap-2 no-wrap"):
                        ui.label(entry["time"]).classes("text-slate-500 shrink-0")
                        ui.label(f"[{entry['direction']}]").classes("text-slate-400 shrink-0 w-32")
                        ui.label(f"[{st}]").classes(f"{color_cls} shrink-0 w-28")
                        ui.label(f"From: {entry['sender']}").classes("hk-glow-amber shrink-0")
                        ui.label(f"| {entry['detail']}").classes("text-slate-200 break-all")

                    if entry["reason"] or entry["next_state"]:
                        with ui.row().classes("w-full items-center gap-3 pl-20 text-xs"):
                            if entry["reason"]:
                                ui.label(f"Reason: {entry['reason']}").classes("hk-glow-danger font-semibold")
                            if entry["next_state"]:
                                ui.label(f"→ Next State: {entry['next_state']}").classes("hk-glow-cyan")

    def sim_tick():
        if ctrl.sim_enabled and not ctrl.running:
            ctrl.process_line(ctrl.sim_serial.generate_telemetry_frame())

    ui.timer(0.1, refresh_ui)
    ui.timer(1.0, sim_tick)


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title="RP2350 Zero-Trust Security Dashboard", port=8080, reload=False)
