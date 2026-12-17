# `esp32-ble-ota`

Over-The-Air (OTA) firmware updates over Bluetooth Low Energy (BLE) for the ESP32 family — providing both:

- **A host CLI (`esp32-ble-ota`)** to push a `.bin` firmware image over BLE to any device exposing the `esp32-ble-ota` GATT service.
- **A `#![no_std]` Rust library (`esp32_ble_ota`)** built on **Embassy** and **`trouble-host`** to add reliable, rollback-safe BLE OTA to your own ESP32 firmware.

---

## 1. Flashing a Device Over BLE (CLI)

If your ESP32 already exposes the `esp32-ble-ota` GATT service (for example after flashing `ble-ota-bootstrap`, converting a Shelly with [`shelly-esp32-takeover`](https://github.com/etnz/shelly-esp32-takeover), or running a firmware built with this library), use the **`esp32-ble-ota`** CLI to push a raw ESP-IDF `.bin` image by Bluetooth MAC address.

### Install

Download a prebuilt binary for **Linux (`x86_64`)**, **Raspberry Pi / Linux (`aarch64`)**, **macOS (`arm64` / `x86_64`)**, or **Windows (`x86_64`)** from the [GitHub Releases](https://github.com/etnz/esp32-ble-ota/releases/latest) page, or install from source:

```bash
cargo install --git https://github.com/etnz/esp32-ble-ota --features cli --bin esp32-ble-ota
```

### Usage

```bash
esp32-ble-ota AA:BB:CC:DD:EE:FF path/to/firmware.bin
```

What the CLI does automatically:
1. **Validates the `.bin` locally** before opening BLE (ESP-IDF `0xE9` magic, segment layout, XOR checksum, and appended SHA-256 trailer).
2. **Verifies the target device:** connects to the MAC address, checks `FirmwareIdentity` (short-circuiting as `UP TO DATE` if the device already runs the exact same SHA-256, unless `--force` is passed), and checks `DeviceInfo` (protocol v2 and inactive OTA slot capacity).
3. **Streams with full retry & resume:** transfers 4 KB IEEE CRC-32 windows with automatic `WINDOW_NAK` single-window retries (`--max-window-retries`), reconnect-and-resume from the device's persisted 4 KB checkpoint if the BLE link drops (`--max-session-retries`), and commits via `COMMIT` / `COMMIT_OK`.
4. **Verifies the new version after reboot:** waits for the ESP32 to restart (`--reboot-wait`), reconnects, re-reads `FirmwareIdentity`, and confirms the new SHA-256 is active — exiting with an error if the bootloader rolled back to the previous slot.

Useful flags:
- `--force` — flash even if the device already reports the same SHA-256.
- `--skip-verify` — skip post-reboot `FirmwareIdentity` check (useful when flashing a firmware that does not expose `FirmwareIdentity`).
- `--chunk-size <20..=495>` — ATT `Write Without Response` payload size (default `244`, aligned 1:1 with BLE 4.2 DLE).
- `--scan-timeout <secs>`, `--reboot-wait <secs>`, `--verify-attempts <n>` — tune BLE scan and reboot timing.

---

## 2. Adding BLE OTA to an ESP32 Rust Firmware (Library)

### What the Library Does

`esp32_ble_ota` is a `#![no_std]` crate for **Embassy + `trouble-host`** that handles the entire firmware-update lifecycle on the ESP32:

- **Static open-access GATT service (`OtaService`):** drop it into your `#[gatt_server]` struct alongside your own application services. Negotiates BLE 4.2+ DLE (`251` octets) automatically on connect.
- **Resumable 4 KB windowed transfer (`OtaEngine`):** verifies each 4 KB window with IEEE CRC-32 before lazily erasing and programming that single Flash sector, recovers from dropped `Write Without Response` packets via `WINDOW_NAK`, and preserves 4 KB checkpoints across disconnects.
- **Full ESP-IDF image validation before switching slots:** reads back the written partition and verifies `0xE9` magic, target `chip_id`, segment bounds, XOR checksum, appended SHA-256 trailer, and full-file SHA-256 before touching `otadata`.
- **Dynamic partition discovery & atomic A/B switching (`EspOtaFlashBackend`):** reads the on-Flash partition table (`0x8000`) at runtime to locate `ota_0`, `ota_1`, `otadata`, and `nvs` (works with standard 4 MB, 8 MB, and ESPHome layouts) and switches slots with a single atomic `otadata` write.
- **Real bootloader rollback protection:** exposes `mark_running_firmware_valid` so your firmware confirms itself `Valid` only after startup succeeds; if it panics or hits the watchdog beforehand, a rollback-enabled bootloader reverts to the previous slot automatically.
- **Shared Flash access (`SharedFlash`):** wraps `FlashStorage` in an async mutex so your app can share SPI Flash safely with `nvs` or config storage.

### Supported ESP32 Targets

Enable **exactly one** chip feature when building for hardware:

| Target SoC | Cargo Feature | Rust Target Triple |
| --- | --- | --- |
| **ESP32-C3** *(baseline)* | `esp32c3` | `riscv32imc-unknown-none-elf` |
| **ESP32-C6** | `esp32c6` | `riscv32imac-unknown-none-elf` |
| **ESP32-H2** | `esp32h2` | `riscv32imac-unknown-none-elf` |
| **ESP32-C2** | `esp32c2` | `riscv32imc-unknown-none-elf` |
| **ESP32-S3** | `esp32s3` | `xtensa-esp32s3-none-elf` *(espup)* |

### Integrating Into Your Firmware

#### 1. Add the dependency in `Cargo.toml`

```toml
[dependencies]
esp32-ble-ota = { git = "https://github.com/etnz/esp32-ble-ota", features = ["esp32c6"] } # or esp32c3, esp32s3, ...
```

#### 2. Add `OtaService` to your `trouble-host` GATT server

```rust
use esp32_ble_ota::{OtaService, OtaStateChannel};
use trouble_host::prelude::*;

static OTA_STATE: OtaStateChannel<4> = OtaStateChannel::new();

#[gatt_server]
struct MyGattServer {
    // ...your application services...
    ota: OtaService,
}
```

#### 3. Initialize `SharedFlash`, `EspOtaFlashBackend`, and `OtaGattHandler`

```rust
use esp32_ble_ota::esp_flash::{
    EspOtaFlashBackend, SharedFlash, mark_running_firmware_valid, new_shared_flash, software_reset,
};
use esp32_ble_ota::{FirmwareIdentity, OtaEngine, OtaEngineConfig, OtaGattHandler};
use esp_storage::FlashStorage;
use static_cell::StaticCell;

static FLASH: StaticCell<SharedFlash<'static>> = StaticCell::new();

let shared_flash = FLASH.init(new_shared_flash(FlashStorage::new(peripherals.FLASH)));
let backend = EspOtaFlashBackend::new(shared_flash)
    .await
    .expect("partition table with ota_0, ota_1, and otadata");

// Compute the SHA-256 of the running partition so clients can identify & verify this firmware.
let (_len, active_sha256) = backend
    .compute_active_firmware_sha256()
    .await
    .unwrap_or((0, [0u8; 32]));
let identity = FirmwareIdentity::new("my-firmware", active_sha256).unwrap();

let mut ota_handler = OtaGattHandler::with_identity(
    OtaEngine::new(backend, OtaEngineConfig::default()),
    identity,
);
```

#### 4. Confirm the boot slot once startup succeeds

After your Flash, BLE radio, GATT server, and initial advertising are up cleanly, confirm the running slot so the bootloader does not roll back on the next reset:

```rust
let _ = mark_running_firmware_valid(shared_flash).await;
```

#### 5. Dispatch GATT events to `ota_handler`

```rust
use esp32_ble_ota::GattDispatchOutcome;

// On BLE connection: negotiates BLE 4.2+ DLE (251 octets).
ota_handler.on_connect(&gatt_conn, &stack).await;

// Inside your GATT event loop:
match ota_handler
    .handle_gatt_event(&server.ota, &gatt_conn, event, &OTA_STATE)
    .await
{
    GattDispatchOutcome::Handled { should_reboot: true } => {
        // COMMIT_OK was sent: give the BLE stack a moment to flush, disconnect, and reset.
        Timer::after(Duration::from_millis(250)).await;
        gatt_conn.raw().disconnect();
        Timer::after(Duration::from_millis(100)).await;
        software_reset();
    }
    GattDispatchOutcome::Handled { should_reboot: false } => {}
    GattDispatchOutcome::Unhandled(event) => {
        // Forward to your application's GATT handlers.
    }
}

// On disconnect / periodic 1 s tick:
ota_handler.on_disconnect(&OTA_STATE);
ota_handler.poll_timeout(&server.ota, &gatt_conn, &OTA_STATE).await;
```

For a complete, minimal working example (including hardware watchdog arming and dual-set Legacy + BLE 5.0 Extended Advertising via `ExtendedAdvertisementPair`), see [`src/bin/ble_ota_bootstrap.rs`](src/bin/ble_ota_bootstrap.rs).

---

## 3. Standalone Bootstrap Firmware (`ble-ota-bootstrap`)

If you are provisioning a blank ESP32 over USB and want it to immediately accept BLE OTA updates, build and flash `ble-ota-bootstrap` alongside a rollback-enabled bootloader and [`partitions.csv`](partitions.csv):

```bash
# 1. Build bootstrap firmware (ESP32-C3 or ESP32-C6)
cargo build --release --target riscv32imc-unknown-none-elf --features esp32c3,bootstrap --bin ble-ota-bootstrap

# 2. Build a rollback-enabled 2nd-stage bootloader (one-time per chip; requires idf.py or Docker)
./bootloader/build_bootloader.sh esp32c3

# 3. Flash over USB
espflash flash \
  --bootloader bootloader/bootloader-esp32c3.bin \
  --partition-table partitions.csv \
  --monitor \
  target/riscv32imc-unknown-none-elf/release/ble-ota-bootstrap
```

---

## 4. Running Host Tests

All hardware-independent library modules and the CLI state machine run natively on the host without hardware:

```bash
cargo test
cargo test --features cli --bin esp32-ble-ota
```

---

## Reference Documentation

- [`docs/OTA_PROTOCOL.md`](docs/OTA_PROTOCOL.md) — Exported 128-bit UUIDs, GATT profile, protocol v2 wire format, rollback lifecycle, and Python `bleak` client.
- [`docs/MEMORY_MAP.md`](docs/MEMORY_MAP.md) — Standard 4 MB Flash memory map, ESPHome OTA compatibility, and `nvs` contract.
