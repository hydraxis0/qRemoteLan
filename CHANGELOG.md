# Changelog

All notable changes to **qRemoteLan** are documented in this file.

## [v0.3.3b]

### Fixed
- **PS5 fresh-slot `CE-108262-9` / `RP_CORE_ERROR_LOGIN` fix**: `qremotelan.elf` now populates and automatically heals the local PS5 user ID inside newly created Remote Play pairing slots (preserving existing valid slots untouched). Fixes consoles that had never paired a Remote Play client in that slot crashing with `CE-108262-9` / `RP_CORE_ERROR_LOGIN` right when starting the stream.

---

## [v0.3.2b]

### Fixed
- **PS5 14.10 - 14.42 startup & `elfldr-ps5` compatibility**: rebuilt `qremotelan.elf` against updated `ps5-payload-sdk` (`v0.50` + `14.10`-`14.42` CRT support) to fix immediate startup crashes on PS5 `14.10+`, and forced standard SYSV ELF ABI (`EI_OSABI=0x00`) without `BIND_NOW` so `elfldr-ps5` and Payload Manager accept the payload out of the box.

---

## [v0.3.1b]

### Fixed
- **PS5 11.60 & cross-firmware Remote Play patch fix**: generalized the Remote Play protocol version check in `qremotelan.elf` so firmwares that use a different protocol version value than `13.40`/`13.60` (confirmed on `11.60`, and future-proofing older `8.00`-`10.xx` and newer `14.xx` firmwares) patch cleanly without false positives.

---

## [v0.3.0b]

### Added
- **PS5 native notification & auto-open dashboard**: `qremotelan.elf` now shows a PS5 notification with the console LAN address (`http://<PS5_IP>:19100`) and automatically opens the PS5 Web Browser to the local dashboard on launch. Re-launching while already running notifies and reopens the dashboard cleanly.
- **Autoload controls**: added an `Auto-open on launch: ON/OFF` toggle in the PS5 Web UI (saved only when changed) plus a `--no-browser` flag for autoload setups.
- **Redesigned offline PS5 Web UI with QR code**: cleaner TV and mobile layout with computer setup steps, an inline scannable QR code to this repository, and advanced pairing tools tucked into a collapsible drawer.
- **Standalone `qremotelan.elf` release asset**: published directly alongside the release zip for easier Payload Manager installation.
- **Read-only `/diag` endpoint**: added `http://<PS5_IP>:19100/diag` (read-only, no personal data or keys) to quickly gather firmware pattern info when adding support for new PS5 versions.

### Fixed
- **Broader PS5 firmware compatibility scan**: added a generalized fallback scan in `qremotelan.elf` to cover additional PS5 firmwares (such as `11.60` and `14.x`) when the primary signature differs.
- **Portal cold-start & connection diagnostics**: fixed a console ID encoding issue during offline initialization on Portal `6.0.0`/`7.3.0`, and added native Remote Play error event logging when running with `--keep-hooks` (debug mode only, zero gameplay overhead).
- **Never-signed-in Portal support**: offline hooks now work cleanly even on Portals that have never signed in to PSN.
- **Pairing slot & console discovery reliability**: improved empty PS5 slot detection and added automatic console discovery retries if the payload launches before Remote Play is ready.
- **Safer Portal settings updates**: profile injection and cleanup now update Portal app settings atomically.
- **Cleaner `clean` and `--keep-hooks` flows**: `qremotelan.py clean` now restarts Qmaster automatically, and `--keep-hooks` handles already-active hooks cleanly so live logs stream as expected.

---

## [v0.2.3b]

### Fixed
- **PS5 payload Remote Play detection fix**: fixed a regression introduced in `v0.2.0b` where `qremotelan.elf` could fail to locate Remote Play in memory across PS5 firmwares (reported on `11.60` and `13.60`).
- **Clearer PS5 status diagnostics**: `qremotelan.py` now reports more accurate status details if the PS5 payload cannot finish patching.

---

## [v0.2.2b]

### Fixed
- **Portal 6.0.0 local account & profile read fix**: fixed database queries failing on Portal `6.0.0` (which caused verification errors during profile injection and empty local account data when connecting to the PS5).

---

## [v0.2.1b]

### Fixed
- **Portal 6.0.0 / 5.1.0 cold-start fix**: improved offline cold-start initialization compatibility on older Portal firmwares (`6.0.0` and `5.1.0`).

### Changed
- **Compatibility**: updated PS5 supported range in `README.md` to **8.00 – 13.60+**.

---

## [v0.2.0b]

### Added
- **PS5 multi-firmware support (`8.00 – 13.60+`)**: `qremotelan.elf` now scans dynamically for compatibility instead of relying on a single hardcoded firmware offset, and aborts safely if a firmware is unsupported.
- **PS Portal runtime auto-detection (`5.1.0, 6.0.0, 7.3.0`)**: automatically adapts to the installed Portal firmware at runtime without hardcoded version offsets or manual flags.
- **Improved PS5 status output**: `/status`, the PS5 Web UI, and `qremotelan.py status` now show compatibility scan details.

### Changed
- **Cleaner PS5 RAM patch**: reduced the in-memory PS5 patch to a minimal 2-byte change (with backwards-compatible revert support).
- **CLI defaults**: version-specific override flags now default to `auto` (manual overrides remain available if needed).
- **Documentation**: updated `README.md` compatibility table and added `CHANGELOG.md`.

---

## [v0.1.0b]

### Added
- Initial public beta release of **qRemoteLan**: native LAN Remote Play bridge between stock PlayStation Portal and homebrew PS5 with no PSN required.
- Guided cross-platform orchestrator (`qremotelan.py`) for macOS, Linux, and Windows with automatic `.venv` setup, verified `frida-server` download, LAN auto-discovery, and isolated-AP → home-LAN workflow.
- PS5 payload (`ps5/main.c`, `ps5/dist/qremotelan.elf`) with local LAN dashboard (`:19100`), persistent pairing storage, and RAM-only patching.
- Resident Portal hooks (no PC needed while playing), RAM-only OTA/LAN firewall rules, cleanup commands (`clean` / `unblock-net`), and log redaction.

[v0.3.3b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.3.2b...v0.3.3b
[v0.3.2b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.3.1b...v0.3.2b
[v0.3.1b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.3.0b...v0.3.1b
[v0.3.0b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.3b...v0.3.0b
[v0.2.3b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.2b...v0.2.3b
[v0.2.2b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.1b...v0.2.2b
[v0.2.1b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.0b...v0.2.1b
[v0.2.0b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.1.0b...v0.2.0b
[v0.1.0b]: https://github.com/hydraxis0/qRemoteLan/releases/tag/v0.1.0b
