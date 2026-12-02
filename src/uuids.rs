//! Developer-generated 128-bit UUIDv4 constants for the `esp32-ble-ota` GATT profile.
//!
//! All byte-array constants (`*_BYTES`) are encoded in **Little-Endian (LE)** order as required
//! on the wire by the Bluetooth Core Specification (ATT and GAP Advertising Data structures).
//!
//! | Logical Entry        | Canonical UUID (RFC 4122 / Big-Endian)     |
//! | -------------------- | ------------------------------------------ |
//! | OTA Primary Service  | `e404c852-2e9d-46db-b964-4133810a022f`     |
//! | Control Point        | `f00ed0e2-d347-4487-a940-00cf0156ecbe`     |
//! | Data                 | `60c50a14-9076-4a5c-971b-8c502e99aa81`     |
//! | Device Info          | `f52f60c7-a628-4828-a698-6fe63e985b1d`     |
//! | Firmware Identity    | `4869cc8e-ac5f-49e0-b179-f34f24743cd1`     |

use trouble_host::prelude::Uuid;

/// Canonical RFC 4122 string for the OTA Primary Service UUID.
pub const OTA_SERVICE_UUID_STR: &str = "e404c852-2e9d-46db-b964-4133810a022f";

/// Canonical RFC 4122 string for the OTA Control Point characteristic UUID.
pub const OTA_CONTROL_POINT_UUID_STR: &str = "f00ed0e2-d347-4487-a940-00cf0156ecbe";

/// Canonical RFC 4122 string for the OTA Data characteristic UUID.
pub const OTA_DATA_UUID_STR: &str = "60c50a14-9076-4a5c-971b-8c502e99aa81";

/// Canonical RFC 4122 string for the OTA Device Info characteristic UUID.
pub const OTA_DEVICE_INFO_UUID_STR: &str = "f52f60c7-a628-4828-a698-6fe63e985b1d";

/// Canonical RFC 4122 string for the OTA Firmware Identity characteristic UUID.
///
/// Exposes the full 32-byte active-partition SHA-256 digest followed by the UTF-8 firmware name.
pub const OTA_FIRMWARE_IDENTITY_UUID_STR: &str = "4869cc8e-ac5f-49e0-b179-f34f24743cd1";

/// BLE wire-order (Little-Endian) 16-byte representation of [`OTA_SERVICE_UUID_STR`].
///
/// Big-endian: `e4 04 c8 52 2e 9d 46 db b9 64 41 33 81 0a 02 2f`
pub const OTA_SERVICE_UUID_BYTES: [u8; 16] = [
    0x2f, 0x02, 0x0a, 0x81, 0x33, 0x41, 0x64, 0xb9, 0xdb, 0x46, 0x9d, 0x2e, 0x52, 0xc8, 0x04, 0xe4,
];

/// BLE wire-order (Little-Endian) 16-byte representation of [`OTA_CONTROL_POINT_UUID_STR`].
///
/// Big-endian: `f0 0e d0 e2 d3 47 44 87 a9 40 00 cf 01 56 ec be`
pub const OTA_CONTROL_POINT_UUID_BYTES: [u8; 16] = [
    0xbe, 0xec, 0x56, 0x01, 0xcf, 0x00, 0x40, 0xa9, 0x87, 0x44, 0x47, 0xd3, 0xe2, 0xd0, 0x0e, 0xf0,
];

/// BLE wire-order (Little-Endian) 16-byte representation of [`OTA_DATA_UUID_STR`].
///
/// Big-endian: `60 c5 0a 14 90 76 4a 5c 97 1b 8c 50 2e 99 aa 81`
pub const OTA_DATA_UUID_BYTES: [u8; 16] = [
    0x81, 0xaa, 0x99, 0x2e, 0x50, 0x8c, 0x1b, 0x97, 0x5c, 0x4a, 0x76, 0x90, 0x14, 0x0a, 0xc5, 0x60,
];

/// BLE wire-order (Little-Endian) 16-byte representation of [`OTA_DEVICE_INFO_UUID_STR`].
///
/// Big-endian: `f5 2f 60 c7 a6 28 48 28 a6 98 6f e6 3e 98 5b 1d`
pub const OTA_DEVICE_INFO_UUID_BYTES: [u8; 16] = [
    0x1d, 0x5b, 0x98, 0x3e, 0xe6, 0x6f, 0x98, 0xa6, 0x28, 0x48, 0x28, 0xa6, 0xc7, 0x60, 0x2f, 0xf5,
];

/// BLE wire-order (Little-Endian) 16-byte representation of [`OTA_FIRMWARE_IDENTITY_UUID_STR`].
///
/// Big-endian: `48 69 cc 8e ac 5f 49 e0 b1 79 f3 4f 24 74 3c d1`
pub const OTA_FIRMWARE_IDENTITY_UUID_BYTES: [u8; 16] = [
    0xd1, 0x3c, 0x74, 0x24, 0x4f, 0xf3, 0x79, 0xb1, 0xe0, 0x49, 0x5f, 0xac, 0x8e, 0xcc, 0x69, 0x48,
];

/// `trouble-host` 128-bit UUID for the OTA Primary Service.
pub const OTA_SERVICE_UUID: Uuid = Uuid::new_long(OTA_SERVICE_UUID_BYTES);

/// `trouble-host` 128-bit UUID for the OTA Control Point characteristic.
pub const OTA_CONTROL_POINT_UUID: Uuid = Uuid::new_long(OTA_CONTROL_POINT_UUID_BYTES);

/// `trouble-host` 128-bit UUID for the OTA Data characteristic.
pub const OTA_DATA_UUID: Uuid = Uuid::new_long(OTA_DATA_UUID_BYTES);

/// `trouble-host` 128-bit UUID for the OTA Device Info characteristic.
pub const OTA_DEVICE_INFO_UUID: Uuid = Uuid::new_long(OTA_DEVICE_INFO_UUID_BYTES);

/// `trouble-host` 128-bit UUID for the OTA Firmware Identity characteristic.
pub const OTA_FIRMWARE_IDENTITY_UUID: Uuid = Uuid::new_long(OTA_FIRMWARE_IDENTITY_UUID_BYTES);
