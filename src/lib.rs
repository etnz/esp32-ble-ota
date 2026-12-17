//! # `esp32-ble-ota`
//!
//! A `#![no_std]` Embassy + `trouble-host` BLE Over-The-Air (OTA) firmware update library,
//! standard 4 MB ESPHome-compatible A/B Flash partition switcher with real bootloader rollback,
//! ESP-IDF binary validator, and standalone bootstrap firmware for the BLE-capable ESP32 family
//! (baseline: **ESP32-C3**; portable to **ESP32-C6**, **ESP32-S3**, **ESP32-C2**, and **ESP32-H2**
//! via Cargo chip features).
//!
//! ## Architecture Overview
//!
//! - [`uuid`]: Developer-generated 128-bit UUIDv4 constants and co-located `0x2901` / `0x2904`
//!   descriptor metadata for the OTA GATT profile.
//! - [`partitions`]: Standard ESPHome / Arduino-ESP32 4 MB Flash memory map matching `partitions.csv`
//!   and ESP-IDF `chip_id` constants.
//! - [`protocol`]: Resumable, CRC-checked 4 KB windowed wire protocol v2 codecs (`START`,
//!   `WINDOW_END`, `COMMIT`, `ABORT`, `READY`, `CHUNK_ACK`, `WINDOW_NAK`, `COMMIT_OK`, `ERROR`,
//!   `DeviceInfo`).
//! - [`state`]: Non-blocking lifecycle state channel (`Idle`, `ErasingTarget`, `Transferring`,
//!   `Rebooting`).
//! - [`identity`]: Shared Legacy + BLE 5.0 Extended Advertising firmware-identity convention and
//!   full ESP-IDF application image validation (magic, chip ID, segments, XOR checksum, SHA-256).
//! - [`ota_engine`]: Hardware-independent resumable 4 KB windowed OTA transfer & verification engine.
//! - [`gatt`]: Static open-access `trouble-host` [`gatt::OtaService`] definition and
//!   [`gatt::OtaGattHandler`] delegation with automatic BLE 4.2+ DLE negotiation.
//! - `esp_flash` *(requires an ESP32 chip feature such as `esp32c3` or `esp32c6`)*: Concrete
//!   SPI Flash + dynamic partition discovery + single-write atomic `otadata` A/B switcher and
//!   bootloader rollback helpers (`running_ota_state`, `is_pending_verify`,
//!   `mark_running_firmware_valid`, `mark_running_firmware_invalid_and_reboot`).

#![no_std]
#![warn(missing_docs)]

#[cfg(feature = "esp")]
pub mod esp_flash;
pub mod gatt;
pub mod identity;
pub mod ota_engine;
pub mod otadata;
pub mod partitions;
pub mod protocol;
pub mod state;
pub mod uuid;

pub use gatt::{GattDispatchOutcome, OtaGattHandler, OtaService};
pub use identity::{
    BOOTSTRAP_FIRMWARE_NAME, DecodedIdentity, ESP_IMAGE_CHECKSUM_MAGIC, ESP_IMAGE_HASH_TRAILER_LEN,
    ESP_IMAGE_HEADER_LEN, ESP_IMAGE_HEADER_MAGIC, ESP_IMAGE_MAX_SEGMENTS,
    ESP_IMAGE_SEGMENT_HEADER_LEN, EXT_ADV_MAX_LEN, EspImageSummary, ExtendedAdvertisementPair,
    FULL_SHA256_HEX_LEN, FirmwareIdentity, IDENTITY_COMPANY_ID, IDENTITY_KIND_FULL,
    IDENTITY_KIND_SHORT, IDENTITY_MAGIC, IDENTITY_VERSION, IdentityError, ImageHashError,
    MAX_FIRMWARE_NAME_LEN, MAX_GATT_IDENTITY_LEN, SHORT_SHA256_HEX_LEN,
    compute_partition_image_sha256, parse_esp_image_summary, parse_esp_image_total_len,
    validate_esp_image,
};
pub use ota_engine::{ControlOutcome, OtaEngine, OtaEngineConfig, OtaFlashBackend};
pub use otadata::{
    OtaSelectEntryRaw, OtaStateValue, compute_next_otadata_write, esp_otadata_crc32,
};
pub use partitions::{
    FLASH_MIN_CAPACITY, FLASH_SECTOR_SIZE, NVS_MIN_SIZE, NVS_OFFSET, NVS_SIZE, OTA_0_OFFSET,
    OTA_1_OFFSET, OTA_SLOT_SIZE, OTADATA_OFFSET, OTADATA_SIZE, OtaSlot, PartitionRegion,
    REGION_NVS, REGION_OTA_0, REGION_OTA_1, REGION_OTADATA, REGION_SPIFFS, SPIFFS_OFFSET,
    SPIFFS_SIZE, chip_id, current_target_chip_id,
};
pub use protocol::{
    BOOTSTRAP_DEVICE_NAME, ControlCommand, ControlNotification, DeviceInfo, OtaErrorCode,
    PROTOCOL_VERSION, WINDOW_SIZE, crc32_ieee,
};
pub use state::{OtaState, OtaStateChannel, OtaStateReceiver, OtaStateSender};
pub use uuid::{
    GATT_FORMAT_BOOL, GATT_FORMAT_STRUCT, GATT_FORMAT_UINT8, GATT_FORMAT_UINT16, GATT_FORMAT_UTF8S,
    GATT_NAMESPACE_BT_SIG, GATT_UNIT_PERCENTAGE, GATT_UNIT_UNITLESS, OTA_CONTROL_POINT_DESC,
    OTA_CONTROL_POINT_FORMAT, OTA_CONTROL_POINT_UUID, OTA_CONTROL_POINT_UUID_BYTES,
    OTA_CONTROL_POINT_UUID_STR, OTA_DATA_DESC, OTA_DATA_FORMAT, OTA_DATA_UUID, OTA_DATA_UUID_BYTES,
    OTA_DATA_UUID_STR, OTA_DEVICE_INFO_DESC, OTA_DEVICE_INFO_FORMAT, OTA_DEVICE_INFO_UUID,
    OTA_DEVICE_INFO_UUID_BYTES, OTA_DEVICE_INFO_UUID_STR, OTA_FIRMWARE_IDENTITY_DESC,
    OTA_FIRMWARE_IDENTITY_FORMAT, OTA_FIRMWARE_IDENTITY_UUID, OTA_FIRMWARE_IDENTITY_UUID_BYTES,
    OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_SERVICE_UUID, OTA_SERVICE_UUID_BYTES, OTA_SERVICE_UUID_STR,
    PRESENTATION_FORMAT_BOOL, PRESENTATION_FORMAT_PERCENT_U8, PRESENTATION_FORMAT_STRUCT,
    PRESENTATION_FORMAT_UINT8, PRESENTATION_FORMAT_UINT16, PRESENTATION_FORMAT_UTF8S,
    presentation_format,
};
