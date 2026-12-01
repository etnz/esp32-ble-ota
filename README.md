# `esp32-ble-ota`

A `#![no_std]` Rust crate built on **Embassy** and **`trouble-host`** providing a reusable BLE GATT Over-The-Air (OTA) firmware update service, symmetric A/B Flash partition switching, persistent 32-peer BLE bonding security, and a minimal standalone USB-flashed bootstrap firmware (`ble-ota-bootstrap`) for the BLE-capable ESP32 family.

## Deliverables

1. **Library (`esp32_ble_ota`)** — Reusable `#![no_std]` crate exposing:
   - Static `trouble-host` GATT service (`OtaService`) and exported 128-bit UUIDv4 constants (`uuids`).
   - Synchronized 4 KB windowed OTA transfer engine with full Flash readback SHA-256 verification (`ota_engine`, `protocol`).
   - Persistent, power-loss-safe dual-bank storage for up to **32 simultaneous BLE peer bonds** (`bond_store`) with host-level enforcement (`gatt`, `pairing`).
   - Physical `BOOT` button pairing state machine (`Locked` default, `>= 3 s` → `PairingOpen` for 45 s, `>= 10 s` → full bond reset).
   - Non-blocking lifecycle state notifications (`OtaStateChannel`: `Idle`, `PairingOpen`, `ErasingTarget`, `Transferring`, `Rebooting`).
   - Shared SPI Flash coordination (`esp_flash::SharedFlash`) so downstream firmwares can safely access `app_cfg`.
2. **Bootstrap Firmware (`ble-ota-bootstrap`)** — Minimal standalone binary flashed **once over USB** alongside `partitions.csv`. Contains no application logic and no BTHome advertising: it emits only a connectable BLE advertisement (`ESP32-BLE-OTA`) exposing the OTA GATT service and waits to receive its first application firmware over BLE.
3. **Reference Artifacts & Documentation:**
   - [`partitions.csv`](partitions.csv) — Canonical 4 MB multi-ESP32 partition table.
   - [`docs/MEMORY_MAP.md`](docs/MEMORY_MAP.md) — Complete 4 MB Flash memory map, cross-chip alignment rationale, `bond_store` binary format, and `app_cfg` downstream contract.
   - [`docs/OTA_PROTOCOL.md`](docs/OTA_PROTOCOL.md) — Exported 128-bit UUIDs, GATT profile, windowed wire protocol, security model, downstream Rust integration guide, and BLE central client workflow.

---

## Supported ESP32 Targets

Chip support is selected via Cargo features (enable **exactly one** chip feature when building for hardware):

| Target SoC | Cargo Feature | Rust Target Triple | Bootstrap `BOOT` / LED Defaults |
| --- | --- | --- | --- |
| **ESP32-C3** *(baseline)* | `esp32c3` | `riscv32imc-unknown-none-elf` | `GPIO9` (pull-up, active low) / `GPIO8` (active low — Super Mini) |
| **ESP32-C6** | `esp32c6` | `riscv32imac-unknown-none-elf` | `GPIO9` (pull-up, active low) / `GPIO8` (active low) |
| **ESP32-H2** | `esp32h2` | `riscv32imac-unknown-none-elf` | `GPIO9` (pull-up, active low) / `GPIO8` (active low) |
| **ESP32-C2** | `esp32c2` | `riscv32imc-unknown-none-elf` | `GPIO9` (pull-up, active low) / `GPIO8` (active low) |
| **ESP32-S3** | `esp32s3` | `xtensa-esp32s3-none-elf` *(espup)* | `GPIO0` (pull-up, active low) / `GPIO48` |

> All other GPIOs remain unconfigured (high-impedance input) in `ble-ota-bootstrap` so downstream board wiring is never disturbed during initial bootstrap.

---

## Building & Flashing `ble-ota-bootstrap`

### Prerequisites

```bash
# Install RISC-V bare-metal targets (ESP32-C3 / ESP32-C6 / ESP32-H2 / ESP32-C2)
rustup target add riscv32imc-unknown-none-elf riscv32imac-unknown-none-elf

# Install espflash for one-time USB flashing
cargo install espflash --locked
```

### Build

```bash
# ESP32-C3 (Super Mini baseline)
cargo build --release --target riscv32imc-unknown-none-elf --features esp32c3,bootstrap --bin ble-ota-bootstrap

# ESP32-C6
cargo build --release --target riscv32imac-unknown-none-elf --features esp32c6,bootstrap --bin ble-ota-bootstrap
```

### One-Time USB Flash (with Canonical Partition Table)

```bash
espflash flash \
  --partition-table partitions.csv \
  --monitor \
  target/riscv32imc-unknown-none-elf/release/ble-ota-bootstrap
```

> **Bootloader Note:** `espflash` flashes an OTA-capable 2nd-stage ESP-IDF bootloader alongside `partitions.csv`. Because the partition table cannot be altered over OTA, always flash `ble-ota-bootstrap` with the canonical [`partitions.csv`](partitions.csv).

---

## Running Host Tests

All hardware-independent modules (`uuids`, `partitions`, `protocol`, `state`, `bond_store`, `pairing`, `ota_engine`, `gatt`) run natively on the host against a 4 MB NOR Flash simulator:

```bash
cargo test
```

---

## Quick Reference — 128-bit UUIDs

| Logical Entry | Canonical 128-bit UUID (UUIDv4) | Properties & Security |
| --- | --- | --- |
| **OTA Primary Service** | `e404c852-2e9d-46db-b964-4133810a022f` | Primary Service |
| **Control Point** | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `Write`, `Notify` (+ CCCD `0x2902`), **Encrypted / Bonded** |
| **Data** | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `Write Without Response`, **Encrypted / Bonded** |
| **Device Info** | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `Read`, **Encrypted / Bonded** |

See [`docs/OTA_PROTOCOL.md`](docs/OTA_PROTOCOL.md) for the full wire protocol, downstream Rust integration examples, and BLE central flashing instructions.
