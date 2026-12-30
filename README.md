# Hitag for Flipper Zero (Paxton Write Fork)

> A fork of the Flipper Zero Hitag app that adds **physical EEPROM writing for Paxton Net2 cards**, alongside the original read, sniff, and emulation features for Hitag2 and **Hitag S** (125 kHz LF) transponders in **password** and **crypto** modes.

**Status: Experimental / Research Project.**
This is a proof of concept, not a polished commercial product. While it successfully writes to and emulates real tags, success heavily depends on finding the correct analog coupling sweet spot and requires flashing a custom firmware patch.

No mainline Flipper firmware (Official, Momentum, Unleashed, RogueMaster) natively supports Hitag reading or emulation. The only public prior art is the unmerged Hitag1 / reader-talks-first (RTF) pull request [flipperzero-firmware#2658](https://github.com/flipperdevices/flipperzero-firmware/pull/2658). **This fork extends that base** by introducing physical Hitag2 EEPROM writing (specifically targeting Paxton tokens), a full Hitag S tag implementation, and a faithful tag-emulation path.

> ⚠️ **Legal / Ethical Use Only.** This is a security-research and interoperability tool. Use it exclusively on transponders and readers you own or are explicitly authorized to test. Cloning or emulating access credentials you do not own may be illegal in your jurisdiction.

## Documentation

- 📖 **Reference** — [`docs/REFERENCE.md`](docs/REFERENCE.md): covers the original menus, Hitag2 / Hitag S handshakes, encoding schemes, and limitations.
  *(**Note:** The reference documentation has not yet been updated to cover the new Paxton write features and CLI telemetry introduced in this fork.)*

## Features

**Hitag2 (PCF7936-class)**
- **Write Paxton Tokens:** Encode a decimal Paxton Net2 token number on-device and physically program it into pages 4 and 5 of a password-mode tag. The write is strictly verified via read-back before success is reported. (See [Writing a Paxton Token](#writing-a-paxton-token) below).
- **Read:** Read a password-mode tag (UID + password + 8 pages).
- **Sniff:** Passively capture a real reader's transaction to recover its password.
- **Emulate:** Emulate a tag to a reader (Normal / Tolerant modes, Fixed / Auto reply timing).
- **Crypto Mode Emulation:** Full `nRaR` mutual authentication using the 48-bit Hitag2 stream cipher, followed by encrypted page reads.
- **Crypto Nonce Sniff:** Passively collect the reader's `nR/aR` auth nonces to a file for PC-side `hitag2crack` tools.

**Hitag S (incl. 8268/8310)**
- **Emulate:** A complete Hitag S tag (`UID_REQ → SELECT → READ/WRITE`) across all four reader modes (Standard / Advanced ×2 / Fast-Advanced).
- **Authentication:** Supports crypto/challenge, 8268/8310 **password**, and enforces config **lock bits** (LKP / LCON / LCKn) on read and write.
- **Read:** UID + SELECT are implemented; the full page loop is coupling-limited.
- **82xx Sniff:** Passively capture the 4-byte 8268/8310 password the reader writes to virtual page 64 (CRC-checked).

**General**
- **Detect:** Auto-rotates Hitag2 → Hitag1 → Hitag S until a tag answers.
- **Load / Save:** Manage `.hitag` dumps; edit the Hitag2 **password**, Hitag S **crypto key**, and **82xx password** directly from the menu.
- **Persistent Settings:** Keys, emulation tuning, and debug toggles survive a reboot (`settings.conf`).
- **Debug Traces:** Diagnostic transaction logs are only written to the SD card when explicitly toggled on.

<p align="center">
  <img src="docs/img/menu.png" width="235" alt="Main menu" />
  <img src="docs/img/emulate.png" width="235" alt="Emulate Hitag2 — live AUTH / PWD / RD readout" />
  <img src="docs/img/emulate_hts.png" width="235" alt="Emulate Hitag S with the coupling hint" />
</p>

## Requirements

- A Flipper Zero running **Momentum firmware patched with the RTF HAL** ([`firmware/`](firmware/)). The FAP relies on `furi_hal_rfid_rtf_*` symbols that the stock SDK does not provide — **the `.fap` alone will not run on unpatched firmware.**

## Install

Installation is a two-part process. See [`firmware/README.md`](firmware/README.md) for full details.

1. **Firmware:** Apply [`firmware/rtf-hal.patch`](firmware/rtf-hal.patch) to a Momentum tree (base commit `e1784e7`), then build and flash:
   ```bash
   git apply --3way firmware/rtf-hal.patch
   ./fbt flash_usb
   ```
2. **App:** Build the app against the patched SDK — either in-tree (`./fbt fap_hitag`) or externally (`UFBT_HOME=/path/to/patched-sdk ufbt build`) — and drop the resulting `hitag.fap` into `SD Card / apps / RFID`. *(It still requires the patched firmware from step 1).*

## Usage

Open **Apps → RFID → Hitag**. Lay the tag (or the reader) against the **bottom / back side** of the Flipper, where the 125 kHz LF coil is located.

> **Coupling is the primary bottleneck — you must find it physically.**
> LF coupling is highly position-sensitive; a few millimetres dictate whether a transaction succeeds. **Slowly rub or slide the tag against the bottom back of the Flipper.** If a read stalls or a write fails to verify, keep moving it a millimetre at a time until it couples.

### Watching the Live Logs (Flipper CLI)
The Flipper's screen only shows basic progress. The actual diagnostic telemetry streams to the **Flipper CLI logs**. Connect via `./fbt log` in your terminal (or use the qFlipper/FlipperLab CLI console) and watch it live while operating the app:

*   **Writing:** The CLI logs every attempt in real-time. The app retries automatically, but it only succeeds when you hold the tag in the sweet spot. **If the CLI isn't showing `echo` lines, move the tag while watching the terminal.**
    *   `p4 a16 (echo 0, sig 37/37, min 171ms)` — Retry heartbeat with signal gauge.
    *   `p4 a6 echo 28B (arm+141ms)` — The tag acknowledged the write command.
    *   `p4 a6 CONFIRMED 21084084 (arm+144ms, echo->ver 3ms)` — Read-back matched; write successful.
    *   `p4 already 21084084 - skipped` — Page already held the value; write skipped.
    *   `DATA->cfg (session lost)` — The data payload arrived after the tag dropped its write-wait state.

Expect to hunt for the sweet spot, and expect it to be intermittent.

### Writing a Paxton Token

**Write → Set Token** allows you to input a decimal card number (up to 8 digits). **Write → Write** then encodes it and physically programs pages 4 and 5.

The app uses the **Paxton Net2** encoding scheme (ported from Proxmark3's `paxton_net2_encode`). When you enter the decimal number printed on your fob, the Flipper encodes it on the fly: it assigns an odd-parity bit to each digit, packs them into 5-bit groups, inserts two zero bits after the sixth digit, and appends an end sentinel and form-factor byte. The app then writes this exact byte layout to the tag.

Each write attempt is executed as a single, pre-built DMA script (`START_AUTH → password → WRITE_PAGE → gap → DATA → t_PROG → READ-back`) that retries until the read-back matches. **Success is only reported when the page reads back as the exact value you requested**, which is strictly safer than Proxmark3's default "silence after data means programmed" assumption. A good physical hold completes in roughly ten seconds.

**Scope and Limits:**
- **Password mode only** (`config & 0x08 == 0`). Crypto-mode writes require the full cipher write path and are not implemented.
- **Pages 4 and 5 only.** Pages 6–7 are left exactly as the tag has them, matching Proxmark3's `lf paxton clone --id` behaviour.
- Writing is coupling-limited; most attempts will receive no acknowledgement from the tag. This is a limitation of the LF radio hardware, not the protocol.

For a detailed breakdown of what each menu does and the protocol handshakes involved, see the [reference](docs/REFERENCE.md).

The bundled dump is a **demo placeholder** — load or read your own tag.

## How it works

Hitag is a **125 kHz LF** protocol — it has nothing to do with the Flipper's 13.56 MHz NFC chip. The STM32WB generates the carrier (TIM1), demodulates the reader via the analog comparator (TIM2), and load-modulates the coil (the `pull_out` pin) to emulate a tag. Replies are Manchester / anticollision coded. The Hitag2 crypto mode reuses a small port of the 48-bit Hitag2 stream cipher for mutual auth and per-frame encryption.

**The DMA Constraint:**
Because writing shares the reader's DMA carrier path, it imposes one hard hardware constraint: **the write command and its payload must exist in the same pre-built DMA script.** If they are split across DMA buffer refills, the half-buffer boundary introduces up to 12 ms of timing jitter. If the data arrives late, the tag abandons its write-wait state, treats the 32-bit data frame as a new password, and replies with its config page instead of programming the EEPROM. By keeping both in a single script, the gap is governed purely by the hardware timer and remains identical across every attempt.

## Repository layout

| Path | Role |
|---|---|
| `hitag_app.c` · `hitag_menu.c` | App core: views, scenes, save/load, emulate/read/write handlers, and the nested Submenu UI. |
| `hitag_worker.c` | Shared core: reader-command decoder, DMA plumbing, CRC, and the full emulate tag logic. |
| `hitag1.c` · `hitag2.c` · `hitags.c` | Per-protocol reader threads and frame validators. `hitag2.c` also houses the write state machine and Paxton Net2 encoder. |
| `hitag_app_i.h`, `hitag_worker_i.h` | Internal headers: shared structs, on-air types, constants, and cross-module declarations. |
| `hitag_frames.{c,h}` | Pure reader-frame classifier (Hitag2 + Hitag S) + CRC-8 (PC-testable). |
| `hitag2_cipher.{c,h}` | Minimal Hitag2 48-bit stream cipher for crypto-mode auth (PC-testable). |
| `buffer_stream.{c,h}`, `varint_pair.{c,h}` | Utilities vendored from the upstream `lfrfid` app. |
| `tools/decode_scope.py` | Off-device decode utility for emulate-reply scope dumps. |
| `firmware/` | The RTF HAL firmware patch and application instructions. |
| `docs/` | Landing page and reference documentation. |
| `test/` | Off-device unit tests (frame classifier, CRC-8, cipher keystream). |

## Development

The frame classifier, CRC-8, and cipher are pure modules with off-device unit tests (cross-checked against the Proxmark3 reference implementation):

```bash
make -C test
```

## Credits

- **Hitag1 + RTF base:** [flipperzero-firmware#2658](https://github.com/flipperdevices/flipperzero-firmware/pull/2658).
- **Firmware:** Built and tested on [Momentum firmware](https://github.com/Next-Flip/Momentum-Firmware).
- **Protocol Ground-Truth:** Validated with a [Proxmark3](https://github.com/RfidResearchGroup/proxmark3) (Iceman firmware). The Hitag2 cipher is derived from its public-domain implementation.
- **Paxton / Write Logic:** The Hitag2 write sequence follows Proxmark3's `armsrc/hitag2.c`; the Paxton Net2 token encoding is ported from `client/src/cmdlfpaxton.c`.

## License

GPLv3 — derivative of the GPLv3 flipperzero-firmware RTF work. See [LICENSE](LICENSE).
