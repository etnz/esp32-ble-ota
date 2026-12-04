# `esp32-ble-ota`

A `#![no_std]` Rust crate built on **Embassy** and **`trouble-host`** providing an open-access BLE GATT Over-The-Air (OTA) firmware update service, standard 4 MB ESPHome-compatible A/B Flash partition switching with real bootloader rollback, ESP-IDF binary validation, and a minimal standalone bootstrap firmware (`ble-ota-bootstrap`) for the BLE-capable ESP32 family.

## Deliverables

1. **Library (`esp32_ble_ota`)** — Reusable `#![no_std]` crate exposing:
   - Static open-access `trouble-host` GATT service (`OtaService`) and single-file GATT UUID + `0x2901`/`0x2904` metadata registry (`uuid`).
   - Protocol v2 resumable, CRC-32-checked 4 KB windowed OTA transfer engine (`ota_engine`, `protocol`) with lazy per-sector Flash erase, instant `WINDOW_NAK` single-window retry, disconnect resume, and automatic BLE 4.2+ DLE (`251` octets) negotiation.
   - Full ESP-IDF application binary validation (`identity::validate_esp_image`) verifying magic `0xE9`, target `chip_id`, segment alignment/bounds, XOR checksum, and appended SHA-256 body hash trailer before switching slots.
   - Dynamic on-Flash partition table discovery (`ota_0`, `ota_1`, `otadata`, `nvs`), atomic single-write `otadata` switching (`otadata`), and full rollback lifecycle helpers (`running_ota_state`, `is_pending_verify`, `mark_running_firmware_valid`, `mark_running_firmware_invalid_and_reboot`).
   - Non-blocking lifecycle state notifications (`OtaStateChannel`: `Idle`, `ErasingTarget`, `Transferring`, `Rebooting`).
   - Shared SPI Flash coordination (`esp_flash::SharedFlash`) so downstream firmwares can safely share Flash with `nvs`.
2. **Bootstrap Firmware (`ble-ota-bootstrap`)** — Minimal standalone binary flashed over USB alongside `partitions.csv` (or uploaded directly onto an existing ESPHome device via ESPHome OTA). Emits Legacy + BLE 5.0 Extended Advertising (`ESP32-BLE-OTA`) with active-partition SHA-256 firmware identity, arms a hardware WDT during startup, and confirms itself `Valid` only after BLE advertising succeeds.
3. **Rollback Bootloader Tooling & Reference Docs:**
   - [`partitions.csv`](partitions.csv) — Standard ESPHome / Arduino-ESP32 compatible 4 MB OTA partition table (with a single standard `nvs` partition).
   - [`bootloader/build_bootloader.sh`](bootloader/build_bootloader.sh) + [`bootloader/sdkconfig.defaults`](bootloader/sdkconfig.defaults) — Builds a rollback-enabled 2nd-stage ESP-IDF bootloader (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`).
   - [`docs/MEMORY_MAP.md`](docs/MEMORY_MAP.md) — 4 MB Flash memory map, ESPHome OTA drop-in compatibility, and `nvs` contract.
   - [`docs/OTA_PROTOCOL.md`](docs/OTA_PROTOCOL.md) — Exported 128-bit UUIDs, GATT profile, protocol v2 wire format, rollback lifecycle, downstream Rust integration guide, and Python `bleak` client.

---

## Supported ESP32 Targets

Chip support is selected via Cargo features (enable **exactly one** chip feature when building for hardware):

| Target SoC | Cargo Feature | Rust Target Triple | Bootstrap Status LED Default |
| --- | --- | --- | --- |
| **ESP32-C3** *(baseline)* | `esp32c3` | `riscv32imc-unknown-none-elf` | `GPIO8` (active low — Super Mini) |
| **ESP32-C6** | `esp32c6` | `riscv32imac-unknown-none-elf` | `GPIO8` (active low) |
| **ESP32-H2** | `esp32h2` | `riscv32imac-unknown-none-elf` | `GPIO8` (active low) |
| **ESP32-C2** | `esp32c2` | `riscv32imc-unknown-none-elf` | `GPIO8` (active low) |
| **ESP32-S3** | `esp32s3` | `xtensa-esp32s3-none-elf` *(espup)* | `GPIO48` (active high) |

> No `BOOT` button or extra GPIOs are configured by `ble-ota-bootstrap`.

---

## Building & Flashing `ble-ota-bootstrap`

### 1. Build Firmware

```bash
# ESP32-C3 (Super Mini baseline)
cargo build --release --target riscv32imc-unknown-none-elf --features esp32c3,bootstrap --bin ble-ota-bootstrap

# ESP32-C6
cargo build --release --target riscv32imac-unknown-none-elf --features esp32c6,bootstrap --bin ble-ota-bootstrap
```

### 2. Build Rollback-Enabled Bootloader (One-Time per Chip for USB Provisioning)

Stock `espflash` prebuilt bootloaders do **not** enable `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`. Build a rollback-enabled 2nd-stage bootloader once (uses local `idf.py` or Docker `espressif/idf:v5.4`):

```bash
./bootloader/build_bootloader.sh esp32c3
```

### 3. Flash Over USB (With Rollback Bootloader + Standard Partition Table)

```bash
espflash flash \
  --bootloader bootloader/bootloader-esp32c3.bin \
  --partition-table partitions.csv \
  --monitor \
  target/riscv32imc-unknown-none-elf/release/ble-ota-bootstrap
```

### 4. Or Flash Directly Onto an Existing ESPHome Device via ESPHome OTA

Because `esp32-ble-ota` discovers `ota_0`, `ota_1`, `otadata`, and `nvs` dynamically from the on-Flash partition table (and ESPHome's ESP-IDF bootloader already has rollback enabled), you can convert the ELF to a raw `.bin` and upload it directly over ESPHome OTA:

```bash
espflash save-image --chip esp32c3 \
  target/riscv32imc-unknown-none-elf/release/ble-ota-bootstrap \
  ble-ota-bootstrap.bin
```

---

## Running Host Tests

All hardware-independent modules (`uuid`, `partitions`, `otadata`, `protocol`, `state`, `identity`, `ota_engine`, `gatt`) run natively on the host against a 4 MB NOR Flash simulator:

```bash
cargo test
```

---

## Quick Reference — 128-bit UUIDs

| Logical Entry | Canonical 128-bit UUID (UUIDv4) | Properties (Open Access) |
| --- | --- | --- |
| **OTA Primary Service** | `e404c852-2e9d-46db-b964-4133810a022f` | Primary Service |
| **Control Point** | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `Write`, `Notify` (+ CCCD `0x2902`) |
| **Data** | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `Write Without Response` |
| **Device Info** | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `Read` |
| **Firmware Identity** | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `Read` |

See [`docs/OTA_PROTOCOL.md`](docs/OTA_PROTOCOL.md) for the full protocol v2 specification, rollback lifecycle, downstream Rust integration guide, and Python `bleak` OTA uploader.
