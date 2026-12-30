# Hitag for Flipper Zero

> Read, write, sniff and — uniquely — **emulate** Hitag2 and **Hitag S** (125 kHz LF)
> transponders on a Flipper Zero, including **password** and **crypto** modes.

**Status: experimental · research project.** A proof of concept, not a polished
product: it works against real readers, but success depends on marginal analog
coupling and on a firmware patch you must flash yourself.

No mainline Flipper firmware (official, Momentum, Unleashed, RogueMaster) supports
Hitag read or emulate. The only public prior art is the unmerged Hitag1 /
reader-talks-first (RTF) pull request
[flipperzero-firmware#2658](https://github.com/flipperdevices/flipperzero-firmware/pull/2658);
this project extends it to Hitag2 (password + crypto), **physical Hitag2 EEPROM
writing**, a full Hitag S tag implementation, and a faithful tag-emulation path.

> ⚠️ **Legal / ethical use only.** A security-research and interoperability tool.
> Use it exclusively on transponders and readers you own or are explicitly
> authorized to test. Cloning or emulating access credentials you do not own may be
> illegal in your jurisdiction.

## Documentation

- 🌐 **Landing page** — [`docs/index.html`](docs/index.html), served at
  `https://ilionel.github.io/flipper-hitag2/` once GitHub Pages is enabled
  (Settings → Pages → Deploy from branch → `main` / `/docs`).
- 📖 **Reference** — [`docs/REFERENCE.md`](docs/REFERENCE.md): every menu and its
  implications, the Hitag2 / Hitag S handshakes, the encoding, and the limitations.

## Features

**Hitag2** (PCF7936-class)
- **Read** a password-mode tag (UID + password + 8 pages); **Sniff** a real
  reader's transaction to recover its password; **Emulate** a tag to a reader
  (Normal / Tolerant modes, Fixed / Auto reply timing).
- **Write** a decimal Paxton Net2 token number to pages 4 and 5 of a password-mode
  tag. The number is encoded on-device, programmed, then **read back and verified**
  before success is reported. Physical EEPROM writing on Flipper hardware is
  confirmed working — see [Writing](#writing-a-hitag2-token) below.
- **Crypto mode** emulation — full `nRaR` mutual authentication with the 48-bit
  Hitag2 stream cipher, then encrypted page reads (`Emulate → Hitag2`,
  auto-selected from the dump's crypto config).
- **Crypto nonce sniff** — passively collect the reader's `nR/aR` auth nonces to a
  file for the PC-side `hitag2crack` tools (the Flipper collects; the crack runs on
  a PC — see [REFERENCE §6](docs/REFERENCE.md)).

**Hitag S** (incl. 8268/8310)
- **Emulate** a complete Hitag S tag: `UID_REQ → SELECT → READ/WRITE`, across all
  four reader modes (Standard / Advanced ×2 / Fast-Advanced).
- **Authentication:** crypto/challenge (`--crypto` / `--nrar`), 8268/8310
  **password** (`--82xx`), and config **lock bits** (LKP / LCON / LCKn) enforced
  on read and write.
- **Read** (Flipper as reader): UID + SELECT are implemented; the full page loop
  is coupling-limited (see limitations).
- **82xx sniff** — passively capture the 4-byte 8268/8310 password the reader
  writes to virtual page 64 (CRC-checked) and apply it to the 82xx setting.

**General**
- **Detect** auto-rotates Hitag2 → Hitag1 → Hitag S until a tag answers.
- **Load / Save** `.hitag` dumps; edit the Hitag2 **password**, the Hitag S
  **crypto key** and the **82xx password** from the menu (no dump editing needed).
- **Persistent settings** — keys, emulate tuning and Debug toggles survive a reboot
  (saved to `settings.conf`); **Settings → Reset to defaults** restores the factory set.
- **Debug traces** toggle (off by default): diagnostic transaction logs are only
  written when you ask for them.
- A basic **Hitag1** read/emulate path is included (from the RTF base).

<p align="center">
  <img src="docs/img/menu.png" width="235" alt="Main menu" />
  <img src="docs/img/emulate.png" width="235" alt="Emulate Hitag2 — live AUTH / PWD / RD readout" />
  <img src="docs/img/emulate_hts.png" width="235" alt="Emulate Hitag S with the coupling hint" />
</p>

## Requirements

- A Flipper Zero running **Momentum firmware patched with the RTF HAL**
  ([`firmware/`](firmware/)). The FAP calls `furi_hal_rfid_rtf_*` symbols that the
  stock SDK does not provide — **the `.fap` alone will not run.**

## Install

Two parts — see [`firmware/README.md`](firmware/README.md) for the details.

1. **Firmware.** Apply [`firmware/rtf-hal.patch`](firmware/rtf-hal.patch) to a
   Momentum tree (base commit `e1784e7`), then build & flash:
   ```bash
   git apply --3way firmware/rtf-hal.patch
   ./fbt flash_usb
   ```
2. **App.** Build the app against the patched SDK — either in-tree (`./fbt fap_hitag`)
   or with `UFBT_HOME=/path/to/patched-sdk ufbt build` — and drop the resulting
   `hitag.fap` into `SD Card / apps / RFID`. (It still needs the patched **firmware**
   from step 1).

## Usage

Open **Apps → RFID → Hitag**. Lay the tag (or the reader) against the **bottom / back side** of the Flipper, where the 125 kHz coil is.

> **Coupling is the wall — you have to find it physically.** LF coupling is highly position-sensitive: a few millimetres decide whether it works. **Slowly rub or slide the tag against the bottom back of the Flipper.** If a read stalls or a write fails to verify, keep moving it a millimetre at a time until it couples.
>
> - **Reading / Sniffing / Emulating:** watch the **Flipper's screen** — the signal bar and pages counter while reading. Keep repositioning until they climb.
> - **Writing:** the screen only shows basic progress; the real telemetry streams to the **Flipper CLI**. Connect via `./fbt log` (or a serial terminal) and watch it live.

### Writing while watching the CLI
The write test logs every attempt as it happens:

- `p4 a16 (echo 0, sig 37/37, min 171ms)` — retry heartbeat with the signal gauge
- `p4 a6 echo 28B (arm+141ms)` — the tag acknowledged the write command
- `p4 a6 CONFIRMED 21084084 (arm+144ms, echo->ver 3ms)` — read-back matched
- `p4 already 21084084 - skipped` — page already held the value, write skipped
- `DATA->cfg (session lost)` — the data arrived after the tag dropped its write-wait

**While writing, keep moving the tag the whole time.** The write retries automatically, but it only succeeds when you stay in the sweet spot — **if the CLI isn't showing `echo` lines, move the tag and watch the terminal.**

Expect to hunt for the sweet spot, and expect it to be intermittent. For a detailed breakdown of what each menu does and the protocol handshakes involved, see the [reference](docs/REFERENCE.md).

The bundled dump is a **demo placeholder** — load or read your own tag. For what
each menu does and when to use it, see the [reference](docs/REFERENCE.md).

### Writing a Hitag2 token

**Write → Set Token** takes a decimal card number (up to 8 digits).
**Write → Write** then encodes it and programs pages 4 and 5.

The encoding is Paxton Net2, ported from Proxmark3's `paxton_net2_encode`: eight
decimal digits, an odd-parity bit per digit, packed into 5-bit groups with two zero
bits inserted after the sixth, then an end sentinel and a form-factor byte. You type
the number printed on the fob; the app writes the byte layout that scheme produces.

Each attempt is one pre-built DMA script —
`START_AUTH → password → WRITE_PAGE → gap → DATA → t_PROG → READ-back` — retried
until the read-back matches. **Success is only reported when the page reads back as
the value you asked for**, which is stricter than Proxmark3's "silence after data
means programmed". A good hold completes in around ten seconds; the app keeps
retrying until it verifies or you press Back.

**Scope and limits:**

- **Password mode only** (`config & 0x08 == 0`). Crypto-mode writes need the full
  cipher write path and are not implemented.
- **Pages 4 and 5 only.** Pages 6–7 are left as the tag has them, matching
  Proxmark3's `lf paxton clone --id` behaviour.
- Writing is coupling-limited like everything else here, and most attempts get no
  acknowledgement from the tag. That is the radio, not the protocol.

## How it works

Hitag is **125 kHz LF** — nothing to do with the Flipper's 13.56 MHz NFC chip.
The STM32WB generates the carrier (TIM1), demodulates the reader via the analog
comparator (TIM2), and load-modulates the coil (the `pull_out` pin) to emulate a
tag. Replies are Manchester / anticollision coded and the payload is framed so
the reader strips its fixed start-of-frame and reads all 32 data bits faithfully
(the earlier "leadbit" workaround dropped the top bit — now fixed; validated on a
Proxmark3). The Hitag2 crypto mode reuses a small port of the 48-bit Hitag2 stream
cipher for mutual auth and per-frame encryption.

Writing shares the reader's DMA carrier path, which imposes one hard constraint:
**the write command and its data must live in the same pre-built script.** Splitting
them across DMA buffer refills put up to 12 ms of jitter into the gap between them,
and the tag abandons its write-wait state if the data arrives late — it then treats
the 32-bit data frame as a password and answers with its config page instead of
programming. With both in one script the gap is produced by the timer and is
identical every attempt. Full details in the [reference](docs/REFERENCE.md).

## Repository layout

The code is split by concern (see [REFERENCE §8](docs/REFERENCE.md) for the full table):

| Path | Role |
|---|---|
| `hitag_app.c` · `hitag_menu.c` | App: views / scenes / save-load / emulate+read+write handlers + entry point; and the nested Submenu UI |
| `hitag_worker.c` | Shared core: reader-command decoder, DMA plumbing, CRC, and the whole emulate tag (Hitag1 / Hitag2 password+crypto / Hitag S) |
| `hitag1.c` · `hitag2.c` · `hitags.c` | Per-protocol reader read-threads + reader-frame validators; `hitag2.c` also holds the write state machine and Paxton Net2 encoder |
| `hitag_app_i.h`, `hitag_worker_i.h` | Internal headers: shared structs, on-air types, constants, cross-module decls |
| `hitag_frames.{c,h}` | Pure reader-frame classifier (Hitag2 + Hitag S) + CRC-8, PC-testable |
| `hitag2_cipher.{c,h}` | Minimal Hitag2 48-bit stream cipher (crypto-mode auth), PC-testable |
| `buffer_stream.{c,h}`, `varint_pair.{c,h}` | Utilities vendored from the upstream `lfrfid` app |
| `tools/decode_scope.py` | Off-device decode of the emulate-reply scope dumps |
| `firmware/` | The RTF HAL firmware patch + apply instructions |
| `docs/` | Landing page + reference |
| `test/` | Off-device unit tests (frame classifier, CRC-8, cipher keystream) |

## Development

The frame classifier, CRC-8 and cipher are pure modules with off-device unit
tests (cross-checked against the Proxmark3 reference):

```bash
make -C test
```

## Credits

- Hitag1 + RTF base: [flipperzero-firmware#2658](https://github.com/flipperdevices/flipperzero-firmware/pull/2658).
- Built and tested on [Momentum firmware](https://github.com/Next-Flip/Momentum-Firmware).
- Protocol ground-truth and validation with a [Proxmark3](https://github.com/RfidResearchGroup/proxmark3)
  (Iceman firmware); the Hitag2 cipher is derived from its public-domain implementation.
- The Hitag2 write sequence follows Proxmark3's `armsrc/hitag2.c`; the Paxton Net2
  token encoding is ported from `client/src/cmdlfpaxton.c`.

## License

GPLv3 — derivative of the GPLv3 flipperzero-firmware RTF work. See [LICENSE](LICENSE).
