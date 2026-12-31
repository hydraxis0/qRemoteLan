# Changelog

All notable changes to **qRemoteLan** are documented in this file.

## [v0.2.1b]

### Fixed
- **Portal 6.0.0 / 5.1.0 `RpNativeCoreLibrary.init` overload compatibility** (`portal/portal_offline_hook.js`): added automatic fallback from the 5-argument `init(Context, byte[], String, RPCoreCertInfo, RPCorePlatformType)` overload (Qmaster 7.x) to the 4-argument `init(Context, byte[], String, RPCoreCertInfo)` overload used by Qmaster 6.0.0 / 5.1.0 during cold-start `autoInit()`.

### Changed
- **Documentation**: updated PS5 compatibility range in `README.md` to **8.00 – 13.60+**.

---

## [v0.2.0b]

### Added
- **PS5 multi-firmware dynamic pattern scanning** (`ps5/main.c`, `ps5/dist/qremotelan.elf`): dynamically locates `SceRemotePlay`'s executable `.text` segment and scans for the DWC `RP-SupportCmd` gate across DWC-capable PS5 firmwares (**8.00 – 13.40+**), while keeping a `13.40` fast-path and aborting safely unless a single unique match is found.
- **PS Portal runtime auto-detection** (`portal/`, `qremotelan.py`): removes hardcoded Qmaster version offsets and obfuscated class names so **5.1.0, 6.0.0, and 7.3.0** work out of the box:
  - Scans `libremoteplay.so` executable ranges at runtime to locate the `data.bin` AES key constructor (`portal_inject.py`).
  - Derives the SQLCipher passphrase directly via `SharedPreferences("mdbek")` and `AndroidKeyStore` (`AES/CBC/PKCS7Padding`), with generic SQLCipher database class fallback (`portal_inject.py`, `portal_offline_hook.js`, `portal_clear_state.py`).
  - Auto-detects the DWC version string (`DWC<major.minor.patch>`) from Qmaster's `PackageInfo.versionName` and resolves `RemotePlayClientManager` state/start via Java reflection (`portal_offline_hook.js`, `portal_hook.py`).
- **Expanded PS5 diagnostics**: `/status` JSON, the PS5 Web UI, and `qremotelan.py status` now report `text_size`, `gate_off`, and `gate_scan` (`exact` / `pattern` / `none`).

### Changed
- **Minimal 2-byte PS5 gate patch**: `qremotelan.elf` now patches and reverts only the 2-byte branch instruction (`75 <disp>` ↔ `eb <disp>`) while keeping backwards-compatible revert support for the previous 6-byte patch.
- **CLI defaults**: `--key-offset`, `--key-class`, and `--sysver` now default to `auto` across `qremotelan.py` and `portal/*.py` (manual overrides remain supported).
- **Documentation**: updated `README.md` compatibility matrix and added `CHANGELOG.md`.

---

## [v0.1.0b]

### Added
- Initial public beta release of **qRemoteLan**: native LAN DWC Remote Play bridge between stock PlayStation Portal (Qmaster) and homebrew PS5 with zero PSN cloud dependency.
- Guided cross-platform orchestrator (`qremotelan.py`) for macOS, Linux, and Windows with automatic `.venv` setup, SHA-256 verified `frida-server-17.32.3` download, LAN auto-discovery, and isolated-AP → home-LAN workflow.
- PS5 payload (`ps5/main.c`, `ps5/dist/qremotelan.elf`) with local LAN dashboard (`:19100`), persistent NVS DWC slot management, and RAM-only `SceRemotePlay` patching.
- Resident Portal Frida hooks (`Script.eternalize()`), RAM-only OTA/LAN `iptables` isolation, state cleanup (`clean` / `unblock-net`), and credentials/PSN ID log redaction.

[v0.2.1b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.0b...v0.2.1b
[v0.2.0b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.1.0b...v0.2.0b
[v0.1.0b]: https://github.com/hydraxis0/qRemoteLan/releases/tag/v0.1.0b
