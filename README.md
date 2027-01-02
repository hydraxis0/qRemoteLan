<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
  <img src="assets/logo-light.png" alt="qRemoteLan" width="390">
</picture>

**Native LAN Remote Play for PlayStation Portal**, connecting your stock Portal directly to a homebrew PS5 with zero PSN, zero third-party client, and no PC needed while playing.

[![Latest release](https://img.shields.io/github/v/release/hydraxis0/qRemoteLan?display_name=tag&sort=semver&color=4fd2ee&labelColor=151b2b&label=release)](https://github.com/hydraxis0/qRemoteLan/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-fbbd44?labelColor=151b2b)](LICENSE)
[![Stars](https://img.shields.io/github/stars/hydraxis0/qRemoteLan?style=flat&color=fbbd44&labelColor=151b2b)](https://github.com/hydraxis0/qRemoteLan/stargazers)
[![Open issues](https://img.shields.io/github/issues/hydraxis0/qRemoteLan?color=e8639a&labelColor=151b2b)](https://github.com/hydraxis0/qRemoteLan/issues)
[![Last commit](https://img.shields.io/github/last-commit/hydraxis0/qRemoteLan?color=4fd2ee&labelColor=151b2b)](https://github.com/hydraxis0/qRemoteLan/commits/main)

[![PS5 8.00 - 13.60+](https://img.shields.io/badge/PS5-8.00%20--%2013.60%2B-3b82f6?logo=playstation&logoColor=white&labelColor=151b2b)](#compatibility)
[![PS Portal 5.1.0 · 6.0.0 · 7.3.0](https://img.shields.io/badge/PS%20Portal-5.1.0%20%C2%B7%206.0.0%20%C2%B7%207.3.0-4fd2ee?logo=playstation&logoColor=white&labelColor=151b2b)](#compatibility)
[![Host PC](https://img.shields.io/badge/Host%20PC-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-4fd2ee?labelColor=151b2b)](#quickstart-3-steps)
[![X @hydraxis0](https://img.shields.io/badge/X-@hydraxis0-fbbd44?logo=x&logoColor=white&labelColor=151b2b)](https://x.com/hydraxis0)

</div>

Because it uses the Portal's native DWC Remote Play stack rather than a sideloaded app, **100% of native hardware features work out of the box**: adaptive triggers, haptic feedback, low-latency native video/audio, and the stock Portal UI.

<br>

> [!IMPORTANT]
> - **Disclaimer:** Independent, non-commercial open-source interoperability tool for hardware you own, not affiliated with or endorsed by Sony Interactive Entertainment or any third-party project ([`LICENSE`](LICENSE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
> - **Use at your own risk:** Provided as-is without warranty; the authors are not responsible for any damage, data loss, or unintended firmware updates.
> - **Scope:** Contains **no firmware/privilege-escalation exploits**, **no firmware files**, **no proprietary SDKs or certificates**, and **no piracy functionality**. Requires an already-homebrew-enabled PS5 and an already-rooted Portal; operates purely in RAM and local Remote Play configuration (no bootloader unlock or partition flashing).

---

## Compatibility

| Device | Supported Versions | Requirement |
| --- | --- | --- |
| **PS5** | **8.00 – 13.60+** *(dynamic pattern scan; aborts safely if unmatched)* | Payload loader (`elfldr` / Payload Manager) on home LAN |
| **PS Portal** | **5.1.0, 6.0.0, 7.3.0** *(runtime auto-detection)* | Wireless ADB root (`:5555`, `uid=0`) — e.g. [`Sy1ens/qLiteOut`](https://codeberg.org/Sy1ens/qLiteOut) or [`milh0usec/psportal-6.0.0-root`](https://github.com/milh0usec/psportal-6.0.0-root) *(third-party, not affiliated)* |
| **Host PC** | **macOS, Linux, Windows** | Python 3 + `adb` *(Android Platform Tools)* — **only needed once per Portal boot** |

---

## Quickstart (3 Steps)

1. **PS5** - Load `ps5/dist/qremotelan.elf` on your PS5 (connected to your home LAN). A PS5 notification shows your console IP and the browser opens the offline setup screen automatically (use `Auto-open on launch` or `--no-browser` for autoload setups).
2. **PS Portal** — Root your Portal so wireless ADB (`:5555`) is active as `uid=0`.
   - Using [`milh0usec/psportal-6.0.0-root`](https://github.com/milh0usec/psportal-6.0.0-root) on **7.3.0**? Flash with its built-in `--adb-root` flag:
     ```sh
     python3 tools/build_and_flash.py --fw73 --adb-root --port <PORT>
     ```
     *(Add `--apk` if you also bundle the launcher; `qremotelan.py` handles `adb root` automatically.)*

3. **Host PC** — Run one command (works natively on macOS, Linux, and Windows — no manual `pip` or Frida setup needed):
   ```sh
   python3 qremotelan.py
   ```
   The guided wizard automatically creates `.venv`, downloads and SHA-256 verifies `frida-server-17.32.3`, finds your PS5 & Portal on the LAN (or guides you safely from an isolated ESP32/root AP onto your home Wi-Fi), injects the DWC profile, restarts Qmaster, installs the offline LAN hooks **resident in Portal RAM**, and exits.

   **Close your terminal / turn off your PC**, press the **PS** button on the Portal, and tap **Connect**.

---

## Daily Use & OTA Update Safety

Once paired the first time, the PS5 NVS slot and Portal `data.bin` profile **persist across reboots**:

- **Sleep / Rest Mode (no reboot)**: Root, hooks, and firewall rules stay active — just tap **Connect** on the Portal (no PC needed).
- **After a PS5 reboot**: Re-load `qremotelan.elf` on the PS5.
- **After a Portal power-off or reboot**: Root is temporary in RAM, so you must **always re-root the Portal first** (e.g. via your ESP32 / isolated AP), then run:
  ```sh
  python3 qremotelan.py --skip-inject
  ```
  *(Reuses your saved pairing profile without re-injecting, and still guides you safely whether the Portal is on Home Wi-Fi or still on your isolated AP.)*

<br>

> [!WARNING]
> **Preventing Accidental Firmware Updates (Strongly recommended):** Block **`dwc.dl.playstation.net`** on your home router, Pi-hole, or AdGuard Home.
>
> RAM root and `--block-updater` `iptables` rules are **cleared whenever the Portal powers off or reboots**, while your home Wi-Fi remains saved. Without a router DNS block, booting back up near your home Wi-Fi lets Sony's updater check for updates immediately. If you cannot block DNS on your router, use **Sleep Mode** and **temporarily disable home Wi-Fi** (or switch back to your isolated AP / forget home Wi-Fi before shutting down) before powering the Portal back on to re-root.

---

## Useful Commands

```sh
python3 qremotelan.py                         # Interactive guided wizard (Home Wi-Fi or ESP32 AP -> Home Wi-Fi)
python3 qremotelan.py --skip-inject           # Daily flow after a Portal reboot (reuses saved profile; Home or ESP32 AP)
python3 qremotelan.py connect                 # Home LAN flow directly (auto-discover PS5 + Portal)
python3 qremotelan.py status                  # Scan LAN and show PS5 / Portal / Frida state
python3 qremotelan.py clean                   # Remove injected DWC profile + RAM firewall rules (keeps onboarding)
python3 qremotelan.py unblock-net             # Remove RAM iptables rules live (without rebooting)
```

*(See `python3 qremotelan.py connect --help` for manual IP overrides, `--keep-hooks` debug mode, and firmware-porting flags.)*

---

## Changelog

### **v0.3.3b** *(Latest)*
- **PS5 fresh-slot stream login fix (`CE-108262-9` / `RP_CORE_ERROR_LOGIN`)**: `qremotelan.elf` now sets and automatically repairs the local PS5 user ID on fresh Remote Play pairing slots, fixing crashes right when starting the stream on consoles without a prior pairing in that slot.

### **v0.3.2b**
- **PS5 14.10 - 14.42 startup & `elfldr-ps5` compatibility**: rebuilt `qremotelan.elf` with updated `ps5-payload-sdk` (`14.10`-`14.42` runtime support) and standard SYSV ELF ABI (`EI_OSABI=0x00`, no `BIND_NOW`) for drop-in `elfldr-ps5` / Payload Manager compatibility.

### **v0.3.1b**
- **PS5 11.60 & multi-firmware patch fix**: generalized the Remote Play protocol version check in `qremotelan.elf` so `11.60` (and other firmwares across `8.00 - 14.xx` using different protocol version constants) patch cleanly out of the box.

### **v0.3.0b**
- **PS5 native UX & offline Web UI**: native PS5 notification with LAN IP, automatic PS5 Web Browser launch with an `Auto-open on launch` toggle (`--no-browser` for autoloaders), redesigned TV/mobile dashboard with a scannable repo QR code, and standalone `qremotelan.elf` in the release assets.
- **Broader PS5 compatibility & diagnostics**: generalized fallback scan in `qremotelan.elf` plus a read-only `/diag` endpoint for faster firmware support, offline initialization fix on Portal `6.0.0`/`7.3.0`, and detailed connection error logs under `--keep-hooks`.
- **Reliability fixes**: support for Portals never signed in to PSN, improved PS5 pairing slot and console discovery reliability, atomic Portal settings updates, and cleaner `clean` / `--keep-hooks` restarts.

### **v0.2.3b**
- **PS5 payload detection fix**: fixed a regression from `v0.2.0b` where `qremotelan.elf` could fail to locate Remote Play in memory across PS5 firmwares (`11.60`, `13.60`, etc.), and improved PS5 error diagnostics in `qremotelan.py`.

### **v0.2.2b**
- **Portal 6.0.0 connection fix**: fixed local database queries failing on Portal `6.0.0` (preventing verification errors during injection and empty account fields when connecting to the PS5).

### **v0.2.1b**
- **Portal 6.0.0 / 5.1.0 cold-start fix**: improved offline cold-start initialization compatibility on older Portal firmwares (`6.0.0` / `5.1.0`).
- **Compatibility**: updated PS5 supported range to **8.00 – 13.60+**.

### **v0.2.0b**
- **PS5 multi-firmware support (`8.00 – 13.60+`)**: dynamic compatibility scanning on PS5 (no longer tied to a single firmware offset), with safe abort if unmatched.
- **PS Portal auto-detection (`5.1.0, 6.0.0, 7.3.0`)**: automatic runtime detection across Portal firmwares with no manual version flags required.

### **v0.1.0b**
- Initial public beta: native LAN Remote Play bridge, guided cross-platform wizard (`qremotelan.py`), resident Portal hooks (no PC needed while playing), RAM-only OTA/LAN firewall rules, and PS5 payload (`qremotelan.elf`).

Full details in [`CHANGELOG.md`](CHANGELOG.md).

---

## Advanced Guides

<details>
<summary><b>Project Structure</b></summary>

- `qremotelan.py` — Cross-platform guided wizard & CLI orchestrator (macOS, Linux, Windows). Automatically sets up `.venv`, downloads/verifies official `frida-server-17.32.3`, applies RAM-only firewall rules, and chains the PS5/Portal steps.
- `ps5/` - PS5 payload source (`main.c`, `ui_html.h`, `Makefile`) and prebuilt `dist/qremotelan.elf` with native PS5 notifications, auto-open browser splash, and local LAN dashboard (`:19100`). Dynamically checks firmware compatibility before patching RAM and aborts safely on mismatches.
- `portal/` — Portal-side Python/Frida helpers: profile injection (`portal_inject.py`), offline LAN hooks (`portal_hook.py`, `portal_offline_hook.js`), state cleanup (`portal_clear_state.py`), POSIX Frida/firewall helper (`start_portal_frida.sh`), and local profile key inspector (`portal_extract_keys.py` — **sensitive output**: redact credentials before sharing logs or screenshots). Auto-detects Portal firmware details at runtime (with manual override flags available).

</details>

<details>
<summary><b>Manual / Advanced Usage, Network Topology & Reverting</b></summary>

### Network Topology (Isolated AP → Home LAN)

All three devices (**PS5**, **PS Portal**, **Host PC**) must end up on the same home LAN (with AP/Client Isolation disabled so UDP 9302 DDP discovery and DWC traffic pass directly). Switching the Portal from an isolated root AP (e.g. ESP32) to home Wi-Fi **without rebooting** preserves RAM root, `adbd :5555`, `frida-server`, and RAM `iptables`:

- **Option B (Recommended)**: Block `dwc.dl.playstation.net` on your home router / Pi-hole / AdGuard, then switch the rooted Portal directly onto home Wi-Fi without rebooting.
- **Option A (No router changes)**: Run `python3 qremotelan.py prepare-portal` (or `./portal/start_portal_frida.sh <AP_PORTAL_IP> ./frida-server-17.32.3-android-arm64 --block-updater --lan-only`) while on the isolated AP so OTA and WAN traffic are blocked in RAM first, then switch Portal and PC onto home Wi-Fi without rebooting. Remember to turn off home Wi-Fi (or switch back to the isolated AP) before powering back on after any reboot.

### Manual Dependency Setup (Optional)

**macOS / Linux:**
```sh
./setup_env.sh
```
**Windows (PowerShell / CMD):**
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### Manual Step-by-Step (Without `qremotelan.py`)

1. **PS5**: Load `ps5/dist/qremotelan.elf` and check `curl http://<PS5_IP>:19100/status` (`"patched":true`).
2. **Frida + RAM firewall on Portal**: Download [`frida-server-17.32.3-android-arm64.xz`](https://github.com/frida/frida/releases/tag/17.32.3), decompress, and launch (binds `127.0.0.1:27045` + `adb forward`; pass `--listen-lan` only if you explicitly want `0.0.0.0`):
   ```sh
   xz -d frida-server-17.32.3-android-arm64.xz
   ./portal/start_portal_frida.sh <PORTAL_IP> ./frida-server-17.32.3-android-arm64 --block-updater --lan-only
   ```
   *(If you ran step 2 on an isolated AP, re-run `./portal/start_portal_frida.sh <HOME_PORTAL_IP>` on home Wi-Fi to rebind `adb forward`.)*
3. **Inject DWC profile**:
   ```sh
   python3 portal/portal_inject.py --ps5 http://<PS5_IP>:19100 --device 127.0.0.1:27045
   ```
4. **Restart Qmaster**:
   ```sh
   adb -s <PORTAL_IP>:5555 shell \
     'echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; am force-stop com.playstation.qlite.qmaster; am start -n com.playstation.qlite.qmaster/.MainActivity'
   ```
5. **Install resident hooks in Qmaster RAM** *(exits once resident; omit `--eternalize` for live foreground debug logging)*:
   ```sh
   python3 portal/portal_hook.py --device 127.0.0.1:27045 --eternalize
   ```
6. Press **Connect** on the Portal.

### Reverting Changes

- **Guided**: `python3 qremotelan.py clean`
- **Portal DWC state only**: `python3 portal/portal_clear_state.py --device 127.0.0.1:27045`
- **Portal RAM firewall rules only**: `./portal/start_portal_frida.sh <PORTAL_IP> --unblock-net` (or reboot Portal)
- **PS5 RAM patch**: `curl http://<PS5_IP>:19100/undo` (or reboot PS5)

</details>

<details>
<summary><b>Building the PS5 Payload from Source</b></summary>

Requires the open-source [`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk) (built with tag [`v0.44`](https://github.com/ps5-payload-dev/sdk/releases/tag/v0.44) / commit `f5d40f0`, packaged in [`ps5-payload-dev/pacbrew-repo`](https://github.com/ps5-payload-dev/pacbrew-repo/releases/tag/v0.41.1) release `v0.41.1`). Works natively on macOS/Linux and via WSL or Git Bash on Windows:

```sh
cd ps5
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk LLVM_CONFIG=/path/to/llvm-config
```
*(Defaults: `PS5_PAYLOAD_SDK=$(HOME)/.ps5-payload-sdk/sdk/v0.41.1/opt/ps5-payload-sdk`, auto-detected `llvm-config` with Homebrew fallback on macOS.)*

</details>

---

## Acknowledgments

Thanks to the open-source projects and researchers whose work made this bridge possible:

- **[`Sy1ens/qLiteOut`](https://codeberg.org/Sy1ens/qLiteOut)** (**Sy1ens**) — for starting it all and laying the research and root foundation for the PlayStation Portal homebrew development scene *(independent third-party project, not affiliated)*.
- **Redmoneydash** — for the initial PlayStation Portal **7.3.0** root proof-of-concept.
- **[`milh0usec/psportal-6.0.0-root`](https://github.com/milh0usec/psportal-6.0.0-root)** — for building on qLiteOut with the 6.0.0/7.3.0 root/ADB work used during testing *(independent third-party project, not affiliated)*.
- **[`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk)** (and **`john-tornblom`** / contributors) — for the open-source PS5 payload SDK and toolchain.
- **[`chiaki-ng/chiaki-ng`](https://github.com/chiaki-ng/chiaki-ng)** (**[`streetpea`](https://github.com/streetpea)** & Chiaki contributors) — for the open-source Remote Play knowledge and protocol research that helped make understanding PlayStation Remote Play possible.
- **[Frida](https://frida.re/)** & **[`frida-java-bridge`](https://github.com/frida/frida-java-bridge)** — for the dynamic instrumentation toolkit.
- **[`@xhemp`](https://github.com/xhemp)** — for real-hardware testing and bug reports on PS5 **13.60** and PS Portal **6.0.0** that helped track down and fix multi-firmware compatibility issues.

---

## License

- **Original source code**: **MIT License** ([`LICENSE`](LICENSE)).
- **`portal/frida_java_bridge_prefix.js`**: Third-party bundle of [`frida-java-bridge`](https://github.com/frida/frida-java-bridge) (`LGPL-2.0 WITH WxWindows-exception-3.1`) and transitive dependencies — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`licenses/LGPL-2.0.txt`](licenses/LGPL-2.0.txt).
- **`ps5/dist/qremotelan.elf`**: Statically links runtime components from [`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk/releases/tag/v0.44) (`v0.44` / `f5d40f0`, via [`pacbrew-repo`](https://github.com/ps5-payload-dev/pacbrew-repo/releases/tag/v0.41.1) `v0.41.1`) and is distributed under **`GPL-3.0-or-later`** — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
