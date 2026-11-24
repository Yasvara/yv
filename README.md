# yv (`yv-cli`)

**yv** is a fast, zero-dependency Rust CLI unifying Android/AOSP ROM building, incremental overlayfs deployment, completeness & bootloop safety guards, and **Copy-on-Write (CoW) in-OS dynamic kernel flashing** (zero `fastbootd`!).

## Features

- **`yv build` (replaces `build.sh`):**
  - `systemd-run --user --scope` cgroup memory protection (`MemoryHigh=75%`, `MemoryMax=82%`, automatic OOM `-j/2` retry).
  - Full Soong/Ninja `mka` builds (`bacon`, `kernel`, `sepolicy`, `props`, `auto` 16-core dirty-repo target detector, partition paths) + standalone `kbuild` / `extmod` bypass with automatic `kawal port build-diag`.
  - Log rotation (`log/latest.log`, `log/latest-error.log`), ccache summaries, and `.last_build_targets` tracking.
- **`yv install` (replaces `install.sh` + `installs.py` + `lp_cow_flash.py`):**
  - **Streaming 65 MB `module-info.json` lookup & Soong `.mk` scanner** + **16-core parallel host SHA-256** and batched device diffing.
  - **Pre-push bootloop & completeness guards:**
    - **ELF64/ELF32 `DT_NEEDED` shared-library guard:** verifies every pushed binary/`.so` has all linked shared libraries present on-device or in the same push batch.
    - **Init `.rc` completeness & duplicate service guard:** blocks conflicting `service` declarations without `override` AND verifies declared service binaries exist.
    - **VINTF HAL duplicate manifest guard** & **boot-image ZIP DEX CRC32 ↔ `boot-*.oat`/`vdex` guard**.
    - **SELinux `precompiled_sepolicy.sha256` & `.cil` freshness**, dual-ABI `<lib>.vendor` auto-attach, and symlink backing-target verification.
  - **In-OS Copy-on-Write (CoW) `super` kernel flasher (`yv install kernel`):**
    - Pure-Rust AOSP `liblp` v10.x parser/serializer writing new `vendor_dlkm`/`system_dlkm` strictly into unused 1 MiB-aligned free sectors of `/dev/block/by-name/super`, SHA-256 readback verification, host `lpdump` validation, `kawal img-audit` pre-flash gate, SHA-256 unchanged-partition skip, foreground-game reboot guard, true zero-interruption `--no-reboot`, and automatic safe fallback to `fastbootd`.
- **`yv check`:** Instant read-only completeness audit (missing/unbuilt files, stale companions, ELF `DT_NEEDED` missing libs, VINTF/init/DEX-CRC checks) without pushing anything.
- **`yv clean` (replaces `uninstall.sh` + `install.sh --status/--reset`):** Unified overlayfs check/teardown + `/data` APK override removal & restore.
- **`yv context` & `yv props`:** Source context bundler and protobuf `/data/property/persistent_properties` inspector/cleaner.
- **100% backward-compatible `argv[0]` symlinks:** Symlinking `./build.sh`, `./install.sh`, and `./uninstall.sh` to `yv` automatically dispatches to `yv build`, `yv install`, and `yv clean`.

## Quick Start

```bash
yv build onyx kernel
yv install -s <serial> kernel            # In-OS CoW flash (1 reboot, 0 fastbootd)
yv install -s <serial> -b auto           # Auto-detect dirty targets, build, guard & push
yv check SystemUI                        # Audit missing files, companions & ELF DT_NEEDED
yv clean check                           # Inspect overlayfs + /data APK overrides
yv props list persist.yasvara            # Inspect persisted properties
```

## License

Apache-2.0
