# OTA Service Reference & Usage Guide

This guide documents the complete BLE GAP/GATT wire protocol, developer-generated 128-bit UUIDs, multi-central security model, downstream Rust firmware integration, and BLE central client workflow for **`esp32-ble-ota`**.

All multi-byte integer fields in this protocol are encoded in **Little-Endian (LE)** byte order.

---

## 1. Exported 128-bit UUIDs

Generated as RFC 4122 UUIDv4 identifiers and exported as public constants in `esp32_ble_ota::uuids` (and re-exported at the crate root):

| Logical Entry | Crate Constant | Canonical RFC 4122 UUID (Big-Endian) | BLE Wire Order (`*_BYTES`, Little-Endian) |
| --- | --- | --- | --- |
| **OTA Primary Service** | `OTA_SERVICE_UUID` | `e404c852-2e9d-46db-b964-4133810a022f` | `2f 02 0a 81 33 41 64 b9 db 46 9d 2e 52 c8 04 e4` |
| **Control Point** | `OTA_CONTROL_POINT_UUID` | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `be ec 56 01 cf 00 40 a9 87 44 47 d3 e2 d0 0e f0` |
| **Data** | `OTA_DATA_UUID` | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `81 aa 99 2e 50 8c 1b 97 5c 4a 76 90 14 0a c5 60` |
| **Device Info** | `OTA_DEVICE_INFO_UUID` | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `1d 5b 98 3e e6 6f 98 a6 28 48 28 a6 c7 60 2f f5` |
| **Firmware Identity** | `OTA_FIRMWARE_IDENTITY_UUID` | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `d1 3c 74 24 4f f3 79 b1 e0 49 5f ac 8e cc 69 48` |

---

## 2. Shared Dual-Set Advertising (Legacy + BLE 5 Extended) & Firmware Identity Convention

`ble-ota-bootstrap` and every downstream firmware share one uniform dual-set advertising convention (`ExtendedAdvertisementPair`) under the chip's canonical Public `BD_ADDR`, ensuring compatibility with both **Bluetooth 4.2** passive scanners (e.g., Raspberry Pi Zero 2 W) and **Bluetooth 5.x** scanners / OTA watchers:

### 2.1 Advertising Set 0 — Legacy Connectable & Scannable (`ADV_IND` ≤ 31 B + `SCAN_RSP` ≤ 31 B)
- **`ADV_IND` (≤ 31 bytes):**
  1. **Flags (`0x01`, 3 B):** `0x06` (`LE General Discoverable Mode | BR/EDR Not Supported`)
  2. **Application / Service AD Structures:**
     - In `ble-ota-bootstrap`: Complete List of 128-bit Service UUIDs (`0x07`) = `OTA_SERVICE_UUID_BYTES` (`18 B`, **no** BTHome service data).
     - In downstream firmwares: domain-specific telemetry (e.g., BTHome v2 service data `0x16` UUID `0xFCD2`, `7 B`).
  3. **Compact Firmware Identity (`0xFF`, Manufacturer Specific Data, Company ID `0xFFFF`)** *(when it fits in the remaining `ADV_IND` budget, e.g., `3 + 7 + 21 = 31 B` for `plante`)*:
     - Wire payload after Company ID `0xFFFF` (LE):
       `[0x4F ('O'), 0x01 (version), 0x01 (kind=Short), sha256_hex[0..8], fw_name_utf8...]`
     - `sha256_hex[0..8]`: first **8 lowercase ASCII hex characters** of the running `firmware.bin` SHA-256 (matching `sha256sum firmware.bin`).
     - `fw_name_utf8`: static UTF-8 firmware archetype name (`"ble-ota-bootstrap"`, `"plante"`, etc.).
- **`SCAN_RSP` (≤ 31 bytes):**
  1. **Local Name (`0x09` Complete, or UTF-8-safe `0x08` Shortened if > 29 B):** Device name (`"ESP32-BLE-OTA"` in `ble-ota-bootstrap`; configured device/plant name in downstream firmwares).
  2. **Compact Firmware Identity (`0xFF`, CID `0xFFFF`)** *(fallback if it did not fit in `ADV_IND` and fits in `SCAN_RSP`)*.

### 2.2 Advertising Set 1 — BLE 5.0 Extended Scannable (`AUX_SCAN_RSP`, ≤ 251 bytes)
1. **Full Firmware Identity (`0xFF`, Manufacturer Specific Data, Company ID `0xFFFF`):**
   - Wire payload after Company ID `0xFFFF` (LE):
     `[0x4F ('O'), 0x01 (version), 0x02 (kind=Full), sha256_hex[0..64], fw_name_utf8...]`
   - `sha256_hex[0..64]`: complete **64 lowercase ASCII hex characters** of the running `firmware.bin` SHA-256.
   - `fw_name_utf8`: static UTF-8 firmware archetype name.

---

## 3. GATT Profile & Radio Expectations

| Characteristic | UUID | Properties | Security | Payload |
| --- | --- | --- | --- | --- |
| **Control Point** | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `Write`, `Notify` (+ CCCD `0x2902`) | **Encrypted / Bonded** | Commands (`START`, `COMMIT`, `ABORT`) and notifications (`READY`, `CHUNK_ACK`, `COMMIT_OK`, `ERROR`) |
| **Data** | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `Write Without Response` | **Encrypted / Bonded** | Sequential raw firmware image chunks (up to `ATT_MTU - 3` bytes per packet) |
| **Device Info** | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `Read` | **Encrypted / Bonded** | 6-byte metadata struct (LE) |
| **Firmware Identity** | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `Read` | **Encrypted / Bonded** | `[sha256: [u8; 32], fw_name_utf8...]` (32-byte raw active-partition SHA-256 + UTF-8 firmware name) |

### Radio & Throughput Settings
- **ATT MTU:** Minimum `247 bytes`, supported up to `512 bytes` (`default-packet-pool-mtu-512` enabled in `trouble-host`).
- **BLE 4.2+ Data Length Extension (DLE):** `OtaGattHandler::request_dle` negotiates `max_tx_octets = 251`, `max_tx_time = 2120 us` (call only after link encryption/pairing settles).

---

## 4. Wire Protocol Specification

### 4.1 Device Info (`Read`, `6 bytes`)

| Byte Offset | Type | Field | Description |
| --- | --- | --- | --- |
| `0` | `u8` | `protocol_version` | Currently `1` (`PROTOCOL_VERSION`) |
| `1` | `u8` | `active_slot` | Currently executing OTA slot (`0` = `ota_0`, `1` = `ota_1`) |
| `2..6` | `u32` LE | `max_slot_size` | Maximum capacity in bytes of the inactive target partition (`0x001F0000` = `2,031,616`) |

### 4.2 Control Point Commands (Central → Peripheral, `Write`)

| Command | Opcode | Total Length | Wire Payload |
| --- | --- | --- | --- |
| **`START`** | `0x01` | `37 bytes` | `[0x01, image_size: u32 LE, sha256: [u8; 32]]` |
| **`COMMIT`** | `0x02` | `1 byte` | `[0x02]` |
| **`ABORT`** | `0x03` | `1 byte` | `[0x03]` |

### 4.3 Control Point Notifications (Peripheral → Central, `Notify`)

Subscribe to CCCD `0x2902` on **Control Point** before writing `START`.

| Notification | Opcode | Total Length | Wire Payload | Meaning |
| --- | --- | --- | --- | --- |
| **`READY`** | `0x81` | `1 byte` | `[0x81]` | Inactive OTA slot erased; ready to receive first 4 KB window |
| **`CHUNK_ACK`** | `0x82` | `5 bytes` | `[0x82, bytes_written: u32 LE]` | 4 KB window (or final partial window) flushed to Flash; central may stream next window |
| **`COMMIT_OK`** | `0x83` | `1 byte` | `[0x83]` | Full Flash readback SHA-256 matched and `otadata` atomically switched; clean reset imminent |
| **`ERROR`** | `0xFF` | `2 bytes` | `[0xFF, error_code: u8]` | Session failed or aborted; `otadata` left untouched and engine returned to `Idle` |

### 4.4 Error Codes (`OtaErrorCode`)

| Code | Variant | Cause |
| --- | --- | --- |
| `0x01` | `InvalidCommand` | Unknown opcode or invalid command byte length |
| `0x02` | `InvalidState` | Command or Data packet received in an incompatible state |
| `0x03` | `InvalidImageSize` | `image_size == 0` |
| `0x04` | `ImageTooLarge` | `image_size > max_slot_size` |
| `0x05` | `FlashError` | SPI Flash erase, write, or read error |
| `0x06` | `HashMismatch` | Flash readback SHA-256 did not match `START` digest |
| `0x07` | `WindowOverflow` | Received more than `4096 bytes` before `CHUNK_ACK` or exceeded `image_size` |
| `0x08` | `IncompleteImage` | `COMMIT` received before `bytes_written == image_size` |
| `0x09` | `Timeout` | Transfer inactivity timeout (`30 s` default) elapsed |
| `0x0A` | `NotAuthorized` | Unencrypted or unbonded peer attempted OTA access |
| `0x0B` | `SlotSwitchError` | Atomic `otadata` update failed |
| `0x0C` | `Aborted` | Central sent `ABORT` (`0x03`) |

### 4.5 Synchronized 4 KB Windowed Transfer Flow

```mermaid
sequenceDiagram
    participant C as Bonded BLE Central
    participant P as ESP32 Peripheral (esp32-ble-ota)

    C->>P: Connect + Authenticate (LTK from bond_store)
    C->>P: Negotiate ATT MTU (>= 247, up to 512) & DLE
    C->>P: Read Device Info
    P-->>C: [ver=1, active_slot, max_slot_size]
    C->>P: Enable Control Point Notifications (CCCD = 0x0001)

    C->>P: Write Control Point: START [0x01, image_size LE, sha256]
    Note over P: State = ErasingTarget<br/>Erase inactive slot (yields per 4 KB sector)
    P-->>C: Notify Control Point: READY [0x81]
    Note over P: State = Transferring

    loop For each 4096-byte window (and final partial window)
        loop Packets of up to (ATT_MTU - 3) bytes
            C->>P: Write Without Response (Data): chunk
        end
        Note over C: Pause until CHUNK_ACK
        Note over P: Flush 4 KB window to Flash
        P-->>C: Notify Control Point: CHUNK_ACK [0x82, bytes_written LE]
    end

    C->>P: Write Control Point: COMMIT [0x02]
    Note over P: Read back full image from Flash & compute SHA-256
    alt SHA-256 Matches
        Note over P: Atomically update otadata to new slot<br/>State = Rebooting
        P-->>C: Notify Control Point: COMMIT_OK [0x83]
        Note over P: Clean software_reset() into new slot
    else SHA-256 Mismatch / Any Error
        Note over P: Leave otadata UNTOUCHED<br/>State = Idle
        P-->>C: Notify Control Point: ERROR [0xFF, code]
    end
```

---

## 5. Security, 32-Peer Bonding & Physical `BOOT` Button UX

### 5.1 Multi-Central Bond Capacity (`32` Peers)
- Up to **`32` simultaneous peer bonds** are stored persistently in `bond_store` (`0x3F0000`, 32 KB) and loaded into `trouble-host`'s `HostResources<..., 32>` at startup.
- Authorization is enforced at the BLE host/GATT layer (`OtaGattHandler::on_connect` + `handle_gatt_event`) against `BondStore`, avoiding smaller hardware controller Filter Accept List limits.
- Bonding keys reside exclusively in `bond_store` and survive reboots and all future OTA updates.

### 5.2 Physical `BOOT` Button State Machine

The `BOOT` button (active low with internal pull-up; `GPIO9` on ESP32-C3 Super Mini) is monitored only after the startup guard period (`500 ms`) so boot-mode strapping during reset is never affected:

| Hold Duration | Resulting State / Action | Behavior |
| --- | --- | --- |
| *(Default)* | **`Locked`** | Unbonded peers are rejected and disconnected immediately. Bonded peers in `bond_store` connect and encrypt automatically. |
| **`>= 3 s`** *(released before `10 s`)* | **`PairingOpen`** *(45 s window)* | Allows one new unbonded central to pair and **append** its bond to `bond_store` without overwriting existing bonds. Automatically closes back to `Locked` as soon as the bond completes or the 45 s timer expires. |
| **`>= 10 s`** *(continuous hold)* | **Bond Reset** → **`Locked`** | Erases both banks of `bond_store`, clears all bonds from the BLE stack, disconnects any active peer, and returns to `Locked`. |

### 5.3 Bootstrap Status LED Patterns (`GPIO8`, active low on ESP32-C3 Super Mini)

| `OtaState` | LED Pattern |
| --- | --- |
| `Idle` | Brief heartbeat pulse (`50 ms` ON every `2 s`) |
| `PairingOpen` | Medium `2 Hz` blink (`250 ms` ON / `250 ms` OFF) |
| `ErasingTarget` | Fast `5 Hz` blink (`100 ms` ON / `100 ms` OFF) |
| `Transferring` | Rapid `10 Hz` blink (`50 ms` ON / `50 ms` OFF) |
| `Rebooting` | Solid ON until reset completes |

---

## 6. Downstream Rust Firmware Integration Guide

Downstream firmwares import `esp32-ble-ota` with their target chip feature (e.g. `esp32c3` or `esp32c6`) — **without** the `bootstrap` feature.

### 6.1 `Cargo.toml`

```toml
[dependencies]
esp32-ble-ota = { path = "../esp32-ble-ota", features = ["esp32c3"] }
trouble-host = { version = "0.8", default-features = false, features = [
    "default-packet-pool",
    "default-packet-pool-mtu-512",
    "gatt",
    "peripheral",
    "security",
    "derive",
    "serde",
] }
```

### 6.2 Embedding `OtaService` & Coordinating Shared Resources

```rust,ignore
use embassy_time::{Duration, Instant, Timer};
use esp_storage::FlashStorage;
use trouble_host::prelude::*;
use esp32_ble_ota::esp_flash::{
    EspOtaFlashBackend, SharedFlash, mark_running_firmware_valid, new_shared_flash, software_reset,
};
use esp32_ble_ota::{
    APP_CFG_OFFSET, BondStore, ConnectionAuthOutcome, GattDispatchOutcome, MAX_BONDS,
    OtaEngine, OtaEngineConfig, OtaGattHandler, OtaService, OtaState, OtaStateChannel,
    PairingConfig, PairingController, REGION_BOND_STORE, monitor_boot_button,
};

// 1. Embed `OtaService` statically alongside your own GATT services:
#[gatt_server]
struct MyDeviceServer {
    ota: OtaService,
    // sensor: MySensorService,
}

static OTA_STATE: OtaStateChannel<4> = OtaStateChannel::new();
static PAIRING: PairingController = PairingController::new(PairingConfig::default());

// 2. Share SPI Flash across OTA, BondStore, and your `app_cfg` partition (0x3F8000):
//    let shared_flash = FLASH.init(new_shared_flash(FlashStorage::new(peripherals.FLASH)));
//    mark_running_firmware_valid(shared_flash).await.ok();
//
//    // Reading your own downstream config from `app_cfg` safely:
//    {
//        use embedded_storage::nor_flash::ReadNorFlash;
//        let mut flash = shared_flash.lock().await;
//        let mut cfg_bytes = [0u8; 64];
//        let _ = flash.read(APP_CFG_OFFSET, &mut cfg_bytes);
//    }

// 3. Allocate `HostResources` with `MAX_BONDS` (32) slots and restore persisted bonds:
//    let mut bond_store = BondStore::new(REGION_BOND_STORE);
//    bond_store.load(&mut *shared_flash.lock().await).ok();
//    bond_store.sync_to_stack(&stack);

// 4. Pause latency-sensitive application tasks (e.g., PWM animations) during Flash ops:
async fn animation_guard_task() {
    let mut rx = OTA_STATE.receiver().unwrap();
    loop {
        match rx.changed().await {
            OtaState::ErasingTarget | OtaState::Transferring | OtaState::Rebooting => {
                // Pause PWM / high-frequency timers while Flash operations occur.
            }
            OtaState::Idle | OtaState::PairingOpen => {
                // Resume normal animations.
            }
        }
    }
}

// 5. Inside your BLE connection event loop, delegate OTA & security events:
//    match event {
//        GattConnectionEvent::PairingComplete { bond, .. } => {
//            let mut flash = shared_flash.lock().await;
//            let _ = ota_handler.on_pairing_complete(
//                bond, &mut *flash, &mut bond_store, &PAIRING, &OTA_STATE,
//            );
//        }
//        GattConnectionEvent::Gatt { event } => {
//            // Route OTA handles to `ota_handler`; handle your own characteristics otherwise.
//            let is_ota = match &event {
//                GattEvent::Read(r) => OtaGattHandler::<EspOtaFlashBackend>::is_ota_handle(&server.ota, r.handle()),
//                GattEvent::Write(w) => OtaGattHandler::<EspOtaFlashBackend>::is_ota_handle(&server.ota, w.handle()),
//                _ => false,
//            };
//            if is_ota {
//                if let GattDispatchOutcome::Handled { should_reboot: true } = ota_handler
//                    .handle_gatt_event(&server.ota, &gatt_conn, event, &bond_store, &OTA_STATE)
//                    .await
//                {
//                    Timer::after(Duration::from_millis(250)).await;
//                    software_reset();
//                }
//            } else {
//                // Handle your own application GATT characteristics here.
//            }
//        }
//        GattConnectionEvent::Disconnected { .. } => {
//            ota_handler.on_disconnect(&OTA_STATE);
//        }
//        _ => {}
//    }
```

---

## 7. BLE Central Client Usage Guide

### Step 1: Prepare Raw Application Image

Convert your compiled downstream ELF into a raw ESP-IDF flashable binary and compute its SHA-256 digest:

```bash
espflash save-image --chip esp32c3 \
  target/riscv32imc-unknown-none-elf/release/my-app \
  my-app.bin
```

### Step 2: Pair the Central (First Time Only)

1. Hold the board's `BOOT` button (`GPIO9` on ESP32-C3 Super Mini) for **3 to 9 seconds**, then release.
2. The status LED blinks at `2 Hz` (`PairingOpen`, open for `45 s`).
3. Scan for `ESP32-BLE-OTA` (or service UUID `e404c852-2e9d-46db-b964-4133810a022f`), connect, and initiate BLE pairing/bonding from the central OS/stack.
4. Once bonded, the device stores the bond in `bond_store` and immediately returns to `Locked`. Future connections from this central authenticate automatically without pressing `BOOT`.

### Step 3: Stream Firmware Over BLE (Python `bleak` Reference Flow)

```python
import asyncio, hashlib, struct
from bleak import BleakClient

OTA_CONTROL_UUID = "f00ed0e2-d347-4487-a940-00cf0156ecbe"
OTA_DATA_UUID    = "60c50a14-9076-4a5c-971b-8c502e99aa81"
OTA_INFO_UUID    = "f52f60c7-a628-4828-a698-6fe63e985b1d"
WINDOW_SIZE      = 4096

async def ota_flash(address: str, bin_path: str):
    firmware = open(bin_path, "rb").read()
    digest = hashlib.sha256(firmware).digest()

    async with BleakClient(address) as client:
        # 1. Read Device Info (requires encrypted/bonded link)
        proto_ver, active_slot, max_slot_size = struct.unpack(
            "<BBI", await client.read_gatt_char(OTA_INFO_UUID)
        )
        assert proto_ver == 1 and len(firmware) <= max_slot_size

        # 2. Subscribe to Control Point notifications
        queue = asyncio.Queue()
        await client.start_notify(OTA_CONTROL_UUID, lambda _, data: queue.put_nowait(bytes(data)))

        # 3. Send START [0x01, image_size LE, sha256]
        await client.write_gatt_char(
            OTA_CONTROL_UUID,
            struct.pack("<BI", 0x01, len(firmware)) + digest,
            response=True,
        )
        evt = await asyncio.wait_for(queue.get(), timeout=30.0)
        assert evt == b"\x81", f"Expected READY, got {evt.hex()}"

        # 4. Stream synchronized 4 KB windows
        chunk_size = max(20, min(client.mtu_size - 3, 509))
        for win_start in range(0, len(firmware), WINDOW_SIZE):
            window = firmware[win_start : win_start + WINDOW_SIZE]
            for off in range(0, len(window), chunk_size):
                await client.write_gatt_char(
                    OTA_DATA_UUID, window[off : off + chunk_size], response=False
                )
            ack = await asyncio.wait_for(queue.get(), timeout=15.0)
            assert ack[0] == 0x82, f"Expected CHUNK_ACK, got {ack.hex()}"
            (bytes_written,) = struct.unpack("<I", ack[1:5])
            assert bytes_written == win_start + len(window)

        # 5. Send COMMIT [0x02] and wait for COMMIT_OK [0x83]
        await client.write_gatt_char(OTA_CONTROL_UUID, b"\x02", response=True)
        res = await asyncio.wait_for(queue.get(), timeout=30.0)
        assert res == b"\x83", f"Expected COMMIT_OK, got {res.hex()}"
        print("OTA update committed! Device is rebooting into the new slot.")
```
