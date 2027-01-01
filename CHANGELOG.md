# Changelog

All notable changes to **qRemoteLan** are documented in this file.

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

[v0.2.3b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.2b...v0.2.3b
[v0.2.2b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.1b...v0.2.2b
[v0.2.1b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.2.0b...v0.2.1b
[v0.2.0b]: https://github.com/hydraxis0/qRemoteLan/compare/v0.1.0b...v0.2.0b
[v0.1.0b]: https://github.com/hydraxis0/qRemoteLan/releases/tag/v0.1.0b
