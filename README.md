# qRemoteLan

Use your **PlayStation Portal's built-in native Remote Play** (stock Qmaster) with your homebrew **PS5** over local LAN — **no PSN cloud required, no third-party streaming client, and no PC needed while playing.**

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

1. **PS5** — Load `ps5/dist/qremotelan.elf` on your PS5 (connected to your home LAN).
2. **PS Portal** — Root your Portal so wireless ADB (`:5555`) is active as `uid=0`.

   <details>
   <summary>Using <code>milh0usec/psportal-6.0.0-root</code> (<code>7_3_0_WIP</code>) on 7.3.0? Click to enable <code>adb root</code> before flashing</summary>

   Stock `7_3_0_WIP` starts `adbd` as `uid=2000 (shell)` without `/system/bin/su`, and retail Android `adbd` rejects `adb root` unless `ro.debuggable=1` is set in RAM. Inside your cloned `psportal-6.0.0-root` folder, run this once before `python3 tools/build_and_flash.py --fw73` (patches both `--fw73` and `--fw73 --apk` paths cleanly; `qremotelan.py` then runs `adb root` automatically):

   ```sh
   python3 -c '
   from pathlib import Path
   patch = (
       "\"F=/dev/__properties__/u:object_r:build_prop:s0\",\n"
       "          \"O=$(grep -a -b -o ro.debuggable $F | head -1 | cut -d: -f1)\",\n"
       "          \"case $O in \x27\x27|*[!0-9]*) O=0;; esac\",\n"
       "          \"if [ $O -gt 100 ] && [ \\\"$(dd if=$F bs=1 skip=$((O-92)) count=1 2>/dev/null)\\\" = 0 ]; then printf 1|dd of=$F bs=1 seek=$((O-92)) conv=notrunc 2>/dev/null; fi\",\n"
       "          "
   )
   for rel, anchor in [
       ("7_3_0_WIP/root_adb.js", "\"echo -n u:r:adbd:s0 > /proc/self/attr/current\","),
       ("tools/build_and_flash.py", "\"echo -n u:r:adbd:s0>/proc/self/attr/current;setprop service.adb.tcp.port 5555\","),
   ]:
       p = Path(rel)
       txt = p.read_text(encoding="utf-8")
       if "build_prop:s0" not in txt and anchor in txt:
           p.write_text(txt.replace(anchor, patch + anchor, 1), encoding="utf-8")
           print("Patched", rel)
   '
   ```
   </details>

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

### **v0.2.1b** *(Latest)*
- **Portal 6.0.0 / 5.1.0 cold-start fix**: added automatic 5-arg → 4-arg `RpNativeCoreLibrary.init` fallback in `portal_offline_hook.js` for older Qmaster builds without the `RPCorePlatformType` parameter.
- **Compatibility**: updated PS5 supported range to **8.00 – 13.60+**.

### **v0.2.0b**
- **PS5 multi-firmware support (`8.00 – 13.40+`)**: dynamic `SceRemotePlay` pattern scanning with safe abort on mismatch, minimal 2-byte branch patch, and scan telemetry (`gate_scan` / `gate_off`) in `/status` and Web UI.
- **PS Portal runtime auto-detection (`5.1.0, 6.0.0, 7.3.0`)**: automatic `libremoteplay.so` key-function scan, `AndroidKeyStore`-based SQLCipher passphrase derivation (no obfuscated class names), auto-detected `DWC<version>`, and reflection-based `RemotePlayClientManager` start.
- **CLI**: `--key-offset`, `--key-class`, and `--sysver` now default to `auto` while keeping manual override flags.

### **v0.1.0b**
- Initial public beta: native LAN DWC Remote Play bridge, guided cross-platform wizard (`qremotelan.py`), resident Frida hooks (`Script.eternalize()`), RAM-only OTA/LAN firewall rules, and PS5 payload (`qremotelan.elf`).

Full details in [`CHANGELOG.md`](CHANGELOG.md).

---

## Advanced Guides

<details>
<summary><b>Project Structure</b></summary>

- `qremotelan.py` — Cross-platform guided wizard & CLI orchestrator (macOS, Linux, Windows). Automatically sets up `.venv`, downloads/verifies official `frida-server-17.32.3`, applies RAM-only firewall rules, and chains the PS5/Portal steps.
- `ps5/` — PS5 payload source (`main.c`, `Makefile`) and prebuilt `dist/qremotelan.elf` serving a local LAN dashboard (`:19100`). Dynamically locates the `SceRemotePlay` SupportCmd gate via pattern scan (with a 13.40 fast-path) and aborts safely unless a single unique match is found.
- `portal/` — Portal-side Python/Frida helpers: profile injection (`portal_inject.py`), offline LAN hooks (`portal_hook.py`, `portal_offline_hook.js`), state cleanup (`portal_clear_state.py`), POSIX Frida/firewall helper (`start_portal_frida.sh`), and local profile key inspector (`portal_extract_keys.py` — **sensitive output**: redact credentials before sharing logs or screenshots). Auto-detects Qmaster's native key function, SQLCipher passphrase, and DWC version at runtime (with manual override flags available).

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

---

## License

- **Original source code**: **MIT License** ([`LICENSE`](LICENSE)).
- **`portal/frida_java_bridge_prefix.js`**: Third-party bundle of [`frida-java-bridge`](https://github.com/frida/frida-java-bridge) (`LGPL-2.0 WITH WxWindows-exception-3.1`) and transitive dependencies — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`licenses/LGPL-2.0.txt`](licenses/LGPL-2.0.txt).
- **`ps5/dist/qremotelan.elf`**: Statically links runtime components from [`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk/releases/tag/v0.44) (`v0.44` / `f5d40f0`, via [`pacbrew-repo`](https://github.com/ps5-payload-dev/pacbrew-repo/releases/tag/v0.41.1) `v0.41.1`) and is distributed under **`GPL-3.0-or-later`** — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
