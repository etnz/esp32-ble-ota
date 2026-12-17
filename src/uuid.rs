//! BLE GATT UUIDs and co-located `0x2901` / `0x2904` debug descriptor metadata for `esp32-ble-ota`.
//!
//! This file is the single source of truth for the entire GATT surface of the `esp32-ble-ota`
//! (bootstrap) layer. All `*_BYTES` constants use BLE Little-Endian wire order.
//!
//! | Entry             | UUID (RFC 4122)                        | `0x2901` Description  | `0x2904` Format  |
//! | ----------------- | -------------------------------------- | --------------------- | ---------------- |
//! | OTA Service       | `e404c852-2e9d-46db-b964-4133810a022f` | —                     | —                |
//! | Control Point     | `f00ed0e2-d347-4487-a940-00cf0156ecbe` | `"OTA Control Point"` | `struct` (0x1B)  |
//! | Data              | `60c50a14-9076-4a5c-971b-8c502e99aa81` | `"OTA Data"`          | `struct` (0x1B)  |
//! | Device Info       | `f52f60c7-a628-4828-a698-6fe63e985b1d` | `"OTA Device Info"`   | `struct` (0x1B)  |
//! | Firmware Identity | `4869cc8e-ac5f-49e0-b179-f34f24743cd1` | `"Firmware Identity"` | `struct` (0x1B)  |

use trouble_host::prelude::Uuid;

// ---------------------------------------------------------------------------
// Characteristic Presentation Format (0x2904) Helpers
// ---------------------------------------------------------------------------

/// Bluetooth SIG Presentation Format (`0x2904`) type code: boolean (`0x00` = false, `0x01` = true).
pub const GATT_FORMAT_BOOL: u8 = 0x01;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: unsigned 8-bit integer (`uint8`).
pub const GATT_FORMAT_UINT8: u8 = 0x04;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: unsigned 16-bit integer (`uint16`).
pub const GATT_FORMAT_UINT16: u8 = 0x06;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: UTF-8 string (`utf8s`).
pub const GATT_FORMAT_UTF8S: u8 = 0x19;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: opaque structure (`struct`).
pub const GATT_FORMAT_STRUCT: u8 = 0x1B;
/// Bluetooth SIG Unit UUID (`0x2700`): unitless.
pub const GATT_UNIT_UNITLESS: u16 = 0x2700;
/// Bluetooth SIG Unit UUID (`0x27AD`): percentage (`%`).
pub const GATT_UNIT_PERCENTAGE: u16 = 0x27AD;
/// Bluetooth SIG Assigned Numbers namespace identifier (`0x01`).
pub const GATT_NAMESPACE_BT_SIG: u8 = 0x01;

/// Build a standard 7-byte Bluetooth SIG Characteristic Presentation Format (`0x2904`) value:
/// `[format, exponent, unit_lo, unit_hi, namespace=0x01, desc_lo=0x00, desc_hi=0x00]`.
pub const fn presentation_format(format: u8, exponent: i8, unit: u16) -> [u8; 7] {
    let unit_le = unit.to_le_bytes();
    [
        format,
        exponent as u8,
        unit_le[0],
        unit_le[1],
        GATT_NAMESPACE_BT_SIG,
        0x00,
        0x00,
    ]
}

/// Standard 7-byte `0x2904` Presentation Format for an opaque binary structure (`struct`, unitless).
pub const PRESENTATION_FORMAT_STRUCT: [u8; 7] =
    presentation_format(GATT_FORMAT_STRUCT, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for a UTF-8 string (`utf8s`, unitless).
pub const PRESENTATION_FORMAT_UTF8S: [u8; 7] =
    presentation_format(GATT_FORMAT_UTF8S, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for a boolean (`bool`, unitless).
pub const PRESENTATION_FORMAT_BOOL: [u8; 7] =
    presentation_format(GATT_FORMAT_BOOL, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for an unsigned 8-bit integer (`uint8`, unitless).
pub const PRESENTATION_FORMAT_UINT8: [u8; 7] =
    presentation_format(GATT_FORMAT_UINT8, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for a `uint8` percentage (`0..=100%`).
pub const PRESENTATION_FORMAT_PERCENT_U8: [u8; 7] =
    presentation_format(GATT_FORMAT_UINT8, 0, GATT_UNIT_PERCENTAGE);
/// Standard 7-byte `0x2904` Presentation Format for an unsigned 16-bit integer (`uint16`, unitless).
pub const PRESENTATION_FORMAT_UINT16: [u8; 7] =
    presentation_format(GATT_FORMAT_UINT16, 0, GATT_UNIT_UNITLESS);

// ---------------------------------------------------------------------------
// OTA Primary Service
// ---------------------------------------------------------------------------

/// Canonical RFC 4122 string for the OTA Primary Service UUID.
pub const OTA_SERVICE_UUID_STR: &str = "e404c852-2e9d-46db-b964-4133810a022f";
/// BLE wire-order (Little-Endian) bytes for [`OTA_SERVICE_UUID_STR`].
pub const OTA_SERVICE_UUID_BYTES: [u8; 16] = [
    0x2f, 0x02, 0x0a, 0x81, 0x33, 0x41, 0x64, 0xb9, 0xdb, 0x46, 0x9d, 0x2e, 0x52, 0xc8, 0x04, 0xe4,
];
/// `trouble-host` 128-bit UUID for the OTA Primary Service.
pub const OTA_SERVICE_UUID: Uuid = Uuid::new_long(OTA_SERVICE_UUID_BYTES);

// ---------------------------------------------------------------------------
// Characteristic: OTA Control Point (Write, Notify)
// ---------------------------------------------------------------------------

/// Canonical RFC 4122 string for the OTA Control Point characteristic UUID.
pub const OTA_CONTROL_POINT_UUID_STR: &str = "f00ed0e2-d347-4487-a940-00cf0156ecbe";
/// BLE wire-order (Little-Endian) bytes for [`OTA_CONTROL_POINT_UUID_STR`].
pub const OTA_CONTROL_POINT_UUID_BYTES: [u8; 16] = [
    0xbe, 0xec, 0x56, 0x01, 0xcf, 0x00, 0x40, 0xa9, 0x87, 0x44, 0x47, 0xd3, 0xe2, 0xd0, 0x0e, 0xf0,
];
/// `trouble-host` 128-bit UUID for the OTA Control Point characteristic.
pub const OTA_CONTROL_POINT_UUID: Uuid = Uuid::new_long(OTA_CONTROL_POINT_UUID_BYTES);
/// `0x2901` Characteristic User Description (<= 22 B for single ATT read).
pub const OTA_CONTROL_POINT_DESC: &str = "OTA Control Point";
/// `0x2904` Characteristic Presentation Format (`struct`, unitless).
pub const OTA_CONTROL_POINT_FORMAT: [u8; 7] = PRESENTATION_FORMAT_STRUCT;

// ---------------------------------------------------------------------------
// Characteristic: OTA Data (Write Without Response)
// ---------------------------------------------------------------------------

/// Canonical RFC 4122 string for the OTA Data characteristic UUID.
pub const OTA_DATA_UUID_STR: &str = "60c50a14-9076-4a5c-971b-8c502e99aa81";
/// BLE wire-order (Little-Endian) bytes for [`OTA_DATA_UUID_STR`].
pub const OTA_DATA_UUID_BYTES: [u8; 16] = [
    0x81, 0xaa, 0x99, 0x2e, 0x50, 0x8c, 0x1b, 0x97, 0x5c, 0x4a, 0x76, 0x90, 0x14, 0x0a, 0xc5, 0x60,
];
/// `trouble-host` 128-bit UUID for the OTA Data characteristic.
pub const OTA_DATA_UUID: Uuid = Uuid::new_long(OTA_DATA_UUID_BYTES);
/// `0x2901` Characteristic User Description (<= 22 B for single ATT read).
pub const OTA_DATA_DESC: &str = "OTA Data";
/// `0x2904` Characteristic Presentation Format (`struct`, unitless).
pub const OTA_DATA_FORMAT: [u8; 7] = PRESENTATION_FORMAT_STRUCT;

// ---------------------------------------------------------------------------
// Characteristic: OTA Device Info (Read)
// ---------------------------------------------------------------------------

/// Canonical RFC 4122 string for the OTA Device Info characteristic UUID.
pub const OTA_DEVICE_INFO_UUID_STR: &str = "f52f60c7-a628-4828-a698-6fe63e985b1d";
/// BLE wire-order (Little-Endian) bytes for [`OTA_DEVICE_INFO_UUID_STR`].
pub const OTA_DEVICE_INFO_UUID_BYTES: [u8; 16] = [
    0x1d, 0x5b, 0x98, 0x3e, 0xe6, 0x6f, 0x98, 0xa6, 0x28, 0x48, 0x28, 0xa6, 0xc7, 0x60, 0x2f, 0xf5,
];
/// `trouble-host` 128-bit UUID for the OTA Device Info characteristic.
pub const OTA_DEVICE_INFO_UUID: Uuid = Uuid::new_long(OTA_DEVICE_INFO_UUID_BYTES);
/// `0x2901` Characteristic User Description (<= 22 B for single ATT read).
pub const OTA_DEVICE_INFO_DESC: &str = "OTA Device Info";
/// `0x2904` Characteristic Presentation Format (`struct`, unitless).
pub const OTA_DEVICE_INFO_FORMAT: [u8; 7] = PRESENTATION_FORMAT_STRUCT;

// ---------------------------------------------------------------------------
// Characteristic: Firmware Identity (Read)
// ---------------------------------------------------------------------------

/// Canonical RFC 4122 string for the Firmware Identity characteristic UUID.
pub const OTA_FIRMWARE_IDENTITY_UUID_STR: &str = "4869cc8e-ac5f-49e0-b179-f34f24743cd1";
/// BLE wire-order (Little-Endian) bytes for [`OTA_FIRMWARE_IDENTITY_UUID_STR`].
pub const OTA_FIRMWARE_IDENTITY_UUID_BYTES: [u8; 16] = [
    0xd1, 0x3c, 0x74, 0x24, 0x4f, 0xf3, 0x79, 0xb1, 0xe0, 0x49, 0x5f, 0xac, 0x8e, 0xcc, 0x69, 0x48,
];
/// `trouble-host` 128-bit UUID for the Firmware Identity characteristic.
pub const OTA_FIRMWARE_IDENTITY_UUID: Uuid = Uuid::new_long(OTA_FIRMWARE_IDENTITY_UUID_BYTES);
/// `0x2901` Characteristic User Description (<= 22 B for single ATT read).
pub const OTA_FIRMWARE_IDENTITY_DESC: &str = "Firmware Identity";
/// `0x2904` Characteristic Presentation Format (`struct`, unitless).
pub const OTA_FIRMWARE_IDENTITY_FORMAT: [u8; 7] = PRESENTATION_FORMAT_STRUCT;
