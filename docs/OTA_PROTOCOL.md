# OTA Service Reference & Usage Guide (Protocol v2)

This guide documents the BLE GAP/GATT wire protocol v2, exported 128-bit UUIDs, open-access connection model, ESP-IDF image validation, real bootloader rollback lifecycle, downstream Rust integration, and Python `bleak` OTA client for **`esp32-ble-ota`**.

All multi-byte integer fields in this protocol are encoded in **Little-Endian (LE)** byte order.

---

## 1. Exported 128-bit UUIDs

| Logical Entry | Crate Constant | Canonical RFC 4122 UUID (Big-Endian) | BLE Wire Order (`*_BYTES`, Little-Endian) |
| --- | --- | --- | --- |
| **OTA Primary Service** | `OTA_SERVICE_UUID` | `e404c852-2e9d-46db-b964-4133810a022f` | `2f 02 0a 81 33 41 64 b9 db 46 9d 2e 52 c8 04 e4` |
| **Control Point** | `OTA_CONTROL_POINT_UUID` | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `be ec 56 01 cf 00 40 a9 87 44 47 d3 e2 d0 0e f0` |
| **Data** | `OTA_DATA_UUID` | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `81 aa 99 2e 50 8c 1b 97 5c 4a 76 90 14 0a c5 60` |
| **Device Info** | `OTA_DEVICE_INFO_UUID` | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `1d 5b 98 3e e6 6f 98 a6 28 48 28 a6 c7 60 2f f5` |
| **Firmware Identity** | `OTA_FIRMWARE_IDENTITY_UUID` | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `d1 3c 74 24 4f f3 79 b1 e0 49 5f ac 8e cc 69 48` |

---

## 2. Shared Dual-Set Advertising (Legacy + BLE 5 Extended)

`ble-ota-bootstrap` and every downstream firmware share one uniform dual-set advertising convention (`ExtendedAdvertisementPair`) under the chip's canonical Public `BD_ADDR`:

- **Set 0 — Legacy Connectable & Scannable (`ADV_IND` <= 31 B + `SCAN_RSP` <= 31 B):**
  - Visible to both **Bluetooth 4.2** and **Bluetooth 5.x** scanners.
  - Carries Flags (`0x06`), application AD structures (128-bit OTA Service UUID in `ble-ota-bootstrap`; BTHome v2 in `plante`), Local Name, and Compact Firmware Identity (`0xFF`, CID `0xFFFF`, `[0x4F, 0x01, 0x01, sha256_hex[0..8], fw_name_utf8...]`).
- **Set 1 — BLE 5.0 Extended Scannable (`AUX_SCAN_RSP` <= 251 B):**
  - Carries Full Firmware Identity (`0xFF`, CID `0xFFFF`, `[0x4F, 0x01, 0x02, sha256_hex[0..64], fw_name_utf8...]`).

---

## 3. GATT Profile (Open Access — No Pairing / Bonding Required)

| Characteristic | UUID | Properties | Payload |
| --- | --- | --- | --- |
| **Control Point** | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `Write`, `Notify` (+ CCCD `0x2902`) | Commands (`START`, `WINDOW_END`, `COMMIT`, `ABORT`) and notifications (`READY`, `CHUNK_ACK`, `WINDOW_NAK`, `COMMIT_OK`, `ERROR`) |
| **Data** | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `Write Without Response` | Sequential raw firmware image chunks (up to `ATT_MTU - 3` bytes per packet) |
| **Device Info** | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `Read` | 6-byte metadata struct (`[protocol_version=2, active_slot, max_slot_size LE]`) |
| **Firmware Identity** | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `Read` | `[sha256: [u8; 32], fw_name_utf8...]` |

### Throughput & Radio Settings
- **Open Access:** Any BLE central can connect and access all characteristics immediately without pairing or pressing any button.
- **ATT MTU:** Up to `512 bytes` (`default-packet-pool-mtu-512`).
- **Automatic BLE 4.2+ DLE:** `OtaGattHandler::on_connect` automatically negotiates `max_tx_octets = 251`, `max_tx_time = 2120 us` upon connection.

---

## 4. Wire Protocol v2 Specification

### 4.1 Device Info (`Read`, `6 bytes`)

| Byte Offset | Type | Field | Description |
| --- | --- | --- | --- |
| `0` | `u8` | `protocol_version` | Currently `2` (`PROTOCOL_VERSION`) |
| `1` | `u8` | `active_slot` | Currently executing OTA slot (`0` = `ota_0`, `1` = `ota_1`) |
| `2..6` | `u32` LE | `max_slot_size` | Dynamically discovered byte capacity of the inactive target partition |

### 4.2 Control Point Commands (Central → Peripheral, `Write`)

| Command | Opcode | Total Length | Wire Payload |
| --- | --- | --- | --- |
| **`START`** | `0x01` | `37 bytes` | `[0x01, image_size: u32 LE, sha256: [u8; 32]]` |
| **`COMMIT`** | `0x02` | `1 byte` | `[0x02]` |
| **`ABORT`** | `0x03` | `1 byte` | `[0x03]` |
| **`WINDOW_END`** | `0x04` | `11 bytes` | `[0x04, offset: u32 LE, len: u16 LE, crc32: u32 LE]` |

### 4.3 Control Point Notifications (Peripheral → Central, `Notify`)

Subscribe to CCCD `0x2902` on **Control Point** before writing `START`.

| Notification | Opcode | Total Length | Wire Payload | Meaning |
| --- | --- | --- | --- | --- |
| **`READY`** | `0x81` | `5 bytes` | `[0x81, resume_offset: u32 LE]` | Ready to receive windows starting at `resume_offset` (`0` for fresh transfer, or persisted 4 KB checkpoint if resuming after disconnect) |
| **`CHUNK_ACK`** | `0x82` | `5 bytes` | `[0x82, bytes_written: u32 LE]` | 4 KB window passed CRC-32 check, sector erased lazily & programmed to Flash |
| **`COMMIT_OK`** | `0x83` | `1 byte` | `[0x83]` | Full Flash readback SHA-256 + ESP-IDF binary validation passed and `otadata` atomically switched to `New`; clean reset imminent |
| **`WINDOW_NAK`** | `0x84` | `5 bytes` | `[0x84, expected_offset: u32 LE]` | Window failed length/offset/CRC-32 check (e.g., dropped `Write Without Response` packet); RAM window cleared — immediately re-stream just this 4 KB window from `expected_offset` |
| **`ERROR`** | `0xFF` | `2 bytes` | `[0xFF, error_code: u8]` | Fatal session error or explicit abort; `otadata` left untouched and engine returned to `Idle` |

### 4.4 Error Codes (`OtaErrorCode`)

| Code | Variant | Cause |
| --- | --- | --- |
| `0x01` | `InvalidCommand` | Unknown opcode or invalid command byte length |
| `0x02` | `InvalidState` | Command or Data packet received in an incompatible state |
| `0x03` | `InvalidImageSize` | `image_size == 0` |
| `0x04` | `ImageTooLarge` | `image_size > max_slot_size` |
| `0x05` | `FlashError` | SPI Flash erase, write, or read error |
| `0x06` | `HashMismatch` | Flash readback SHA-256 did not match `START` digest |
| `0x07` | `WindowOverflow` | Window length exceeded bounds |
| `0x08` | `IncompleteImage` | `COMMIT` received before `bytes_written == image_size` |
| `0x09` | `Timeout` | Transfer inactivity timeout (`30 s` default) elapsed (checkpoint preserved) |
| `0x0B` | `SlotSwitchError` | Atomic `otadata` update failed |
| `0x0C` | `Aborted` | Central sent `ABORT` (`0x03`) |
| `0x0D` | `InvalidImage` | ESP-IDF binary validation failed (magic `0xE9`, wrong `chip_id`, bad segments, XOR checksum, or appended SHA-256 trailer) |

### 4.5 Protocol v2 Transfer & Recovery Flow

```mermaid
sequenceDiagram
    participant C as BLE Central
    participant P as ESP32 Peripheral (esp32-ble-ota)

    C->>P: Connect (open access)
    P-->>C: Negotiate BLE 4.2+ DLE (251 octets)
    C->>P: Read Device Info -> [ver=2, active_slot, max_slot_size]
    C->>P: Subscribe to Control Point Notify (CCCD = 0x0001)

    C->>P: Write Control Point: START [0x01, image_size LE, sha256]
    P-->>C: Notify Control Point: READY [0x81, resume_offset LE]

    loop For each 4096-byte window from resume_offset
        loop Packets of up to (ATT_MTU - 3) bytes
            C->>P: Write Without Response (Data): chunk
        end
        C->>P: Write Control Point: WINDOW_END [0x04, offset LE, len LE, crc32 LE]
        alt Length + CRC-32 OK
            Note over P: Lazily erase 4 KB sector + write to Flash
            P-->>C: Notify Control Point: CHUNK_ACK [0x82, bytes_written LE]
        else Dropped / Corrupted Packet
            Note over P: Discard RAM window only (Flash untouched)
            P-->>C: Notify Control Point: WINDOW_NAK [0x84, expected_offset LE]
            Note over C: Immediately re-stream just this 4 KB window
        end
    end

    C->>P: Write Control Point: COMMIT [0x02]
    Note over P: Read back full image: verify SHA-256 +<br/>ESP-IDF magic, chip_id, segments, XOR checksum, hash trailer
    alt Valid Image
        Note over P: Single atomic otadata write (seq++, state=New)
        P-->>C: Notify Control Point: COMMIT_OK [0x83]
        Note over P: software_reset() -> Bootloader marks PendingVerify
    else Invalid / Mismatch
        Note over P: Leave otadata UNTOUCHED
        P-->>C: Notify Control Point: ERROR [0xFF, code]
    end
```

---

## 5. Real Bootloader Rollback Lifecycle

1. **On `COMMIT`**: `EspOtaFlashBackend::activate_slot` atomically writes a single 32-byte `otadata` record (`ota_seq` incremented strictly above the highest valid sequence, `ota_state = New`) into the inactive `otadata` sector.
2. **On First Boot**: A rollback-enabled 2nd-stage bootloader (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` — built via `bootloader/build_bootloader.sh` or already present on ESPHome ESP-IDF devices) transitions `New -> PendingVerify` and boots the new slot.
3. **Hardware WDT + Late Confirmation**: The new firmware arms `TIMG0` MWDT (20 s) immediately after `esp_hal::init` and calls `mark_running_firmware_valid(shared_flash)` **only after** Flash, `nvs`/config, BLE radio, GATT server, and initial `advertise_ext` succeed.
4. **Automatic Rollback**: If the new firmware panics, hits a WDT reset, loses power before confirmation, or explicitly calls `mark_running_firmware_invalid_and_reboot(shared_flash)`, the bootloader marks the slot `Aborted`/`Invalid` on the next boot and automatically reverts to the previous working slot.

---

## 6. BLE Central Client Usage Guide (Python `bleak` v2)

```python
import asyncio, hashlib, struct, zlib
from bleak import BleakClient

OTA_CONTROL_UUID = "f00ed0e2-d347-4487-a940-00cf0156ecbe"
OTA_DATA_UUID    = "60c50a14-9076-4a5c-971b-8c502e99aa81"
OTA_INFO_UUID    = "f52f60c7-a628-4828-a698-6fe63e985b1d"
WINDOW_SIZE      = 4096

async def ota_flash(address: str, bin_path: str):
    firmware = open(bin_path, "rb").read()
    digest = hashlib.sha256(firmware).digest()

    async with BleakClient(address) as client:
        # 1. Read Device Info (open access, no pairing needed)
        proto_ver, active_slot, max_slot_size = struct.unpack(
            "<BBI", await client.read_gatt_char(OTA_INFO_UUID)
        )
        assert proto_ver == 2 and len(firmware) <= max_slot_size

        # 2. Subscribe to Control Point notifications
        queue = asyncio.Queue()
        await client.start_notify(OTA_CONTROL_UUID, lambda _, data: queue.put_nowait(bytes(data)))

        # 3. Send START [0x01, image_size LE, sha256] -> READY [0x81, resume_offset LE]
        await client.write_gatt_char(
            OTA_CONTROL_UUID,
            struct.pack("<BI", 0x01, len(firmware)) + digest,
            response=True,
        )
        evt = await asyncio.wait_for(queue.get(), timeout=15.0)
        assert len(evt) == 5 and evt[0] == 0x81, f"Expected READY, got {evt.hex()}"
        (offset,) = struct.unpack("<I", evt[1:5])

        # 4. Stream CRC-checked 4 KB windows with instant single-window retry on WINDOW_NAK
        chunk_size = max(20, min(client.mtu_size - 3, 509))
        while offset < len(firmware):
            window = firmware[offset : offset + WINDOW_SIZE]
            crc = zlib.crc32(window) & 0xFFFFFFFF
            for pos in range(0, len(window), chunk_size):
                await client.write_gatt_char(
                    OTA_DATA_UUID, window[pos : pos + chunk_size], response=False
                )
            await client.write_gatt_char(
                OTA_CONTROL_UUID,
                struct.pack("<BIHI", 0x04, offset, len(window), crc),
                response=True,
            )
            ack = await asyncio.wait_for(queue.get(), timeout=15.0)
            if ack[0] == 0x82:
                (offset,) = struct.unpack("<I", ack[1:5])
            elif ack[0] == 0x84:
                (offset,) = struct.unpack("<I", ack[1:5])  # Instant retry of this 4 KB window
            else:
                raise RuntimeError(f"OTA error: {ack.hex()}")

        # 5. Send COMMIT [0x02] -> COMMIT_OK [0x83]
        await client.write_gatt_char(OTA_CONTROL_UUID, b"\x02", response=True)
        res = await asyncio.wait_for(queue.get(), timeout=30.0)
        assert res == b"\x83", f"Expected COMMIT_OK, got {res.hex()}"
        print("OTA update validated and committed! Device is rebooting into the new slot.")
```
