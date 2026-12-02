//! # `esp32-ble-ota`
//!
//! A `#![no_std]` Embassy + `trouble-host` BLE Over-The-Air (OTA) firmware update library,
//! A/B Flash partition switcher, persistent 32-peer bond store, and standalone bootstrap firmware
//! for the BLE-capable ESP32 family (baseline: **ESP32-C3**; portable to **ESP32-C6**,
//! **ESP32-S3**, **ESP32-C2**, and **ESP32-H2** via Cargo chip features).
//!
//! ## Architecture Overview
//!
//! - [`uuids`]: Developer-generated 128-bit UUIDv4 constants for the OTA GATT profile.
//! - [`partitions`]: Canonical 4 MB multi-ESP32 Flash memory map matching `partitions.csv`.
//! - [`protocol`]: Synchronized 4 KB windowed wire protocol codecs (`START`, `COMMIT`, `ABORT`,
//!   `READY`, `CHUNK_ACK`, `COMMIT_OK`, `ERROR`, `DeviceInfo`).
//! - [`state`]: Non-blocking lifecycle state channel (`Idle`, `PairingOpen`, `ErasingTarget`,
//!   `Transferring`, `Rebooting`).
//! - [`bond_store`]: Atomic dual-bank persistent storage for up to 32 simultaneous BLE peer bonds
//!   inside `bond_store` (`0x3F0000`).
//! - [`pairing`]: Physical `BOOT` button state machine (`Locked`, `>= 3 s` → `PairingOpen`,
//!   `>= 10 s` → full bond reset) and host-level peer authorization.
//! - [`ota_engine`]: Hardware-independent 4 KB windowed OTA transfer & SHA-256 readback verifier.
//! - [`gatt`]: Static `trouble-host` [`gatt::OtaService`] definition, [`gatt::OtaGattHandler`]
//!   delegation, and [`gatt::BootstrapAdvertisement`] encoder.
//! - `esp_flash` *(requires an ESP32 chip feature such as `esp32c3` or `esp32c6`)*: Concrete
//!   SPI Flash + `esp-bootloader-esp-idf` A/B switcher with shared Flash mutex coordination so
//!   downstream firmwares can safely access `app_cfg`.

#![no_std]
#![warn(missing_docs)]

pub mod bond_store;
#[cfg(feature = "esp")]
pub mod esp_flash;
pub mod gatt;
pub mod identity;
pub mod ota_engine;
pub mod pairing;
pub mod partitions;
pub mod protocol;
pub mod state;
pub mod uuids;

pub use bond_store::{BondStore, BondStoreError, UpsertOutcome};
pub use gatt::{
    BootstrapAdvertisement, ConnectionAuthOutcome, GattDispatchOutcome, OtaGattHandler, OtaService,
};
pub use identity::{
    BOOTSTRAP_FIRMWARE_NAME, DecodedIdentity, EXT_ADV_MAX_LEN, ExtendedAdvertisementPair,
    FULL_SHA256_HEX_LEN, FirmwareIdentity, IDENTITY_COMPANY_ID, IDENTITY_KIND_FULL,
    IDENTITY_KIND_SHORT, IDENTITY_MAGIC, IDENTITY_VERSION, IdentityError, ImageHashError,
    MAX_FIRMWARE_NAME_LEN, MAX_GATT_IDENTITY_LEN, SHORT_SHA256_HEX_LEN,
    compute_partition_image_sha256, parse_esp_image_total_len,
};
pub use ota_engine::{ControlOutcome, OtaEngine, OtaEngineConfig, OtaFlashBackend};
pub use pairing::{
    PairingAction, PairingConfig, PairingController, PairingMode, PeerAuthorization,
    monitor_boot_button,
};
pub use partitions::{
    APP_CFG_OFFSET, APP_CFG_SIZE, BOND_STORE_OFFSET, BOND_STORE_SIZE, FLASH_MIN_CAPACITY,
    FLASH_SECTOR_SIZE, MAX_BONDS, OTA_0_OFFSET, OTA_1_OFFSET, OTA_SLOT_SIZE, OTADATA_OFFSET,
    OTADATA_SIZE, OtaSlot, PartitionRegion, REGION_APP_CFG, REGION_BOND_STORE, REGION_OTA_0,
    REGION_OTA_1, REGION_OTADATA,
};
pub use protocol::{
    BOOTSTRAP_DEVICE_NAME, ControlCommand, ControlNotification, DeviceInfo, OtaErrorCode,
    PROTOCOL_VERSION, WINDOW_SIZE,
};
pub use state::{OtaState, OtaStateChannel, OtaStateReceiver, OtaStateSender};
pub use uuids::{
    OTA_CONTROL_POINT_UUID, OTA_CONTROL_POINT_UUID_BYTES, OTA_CONTROL_POINT_UUID_STR,
    OTA_DATA_UUID, OTA_DATA_UUID_BYTES, OTA_DATA_UUID_STR, OTA_DEVICE_INFO_UUID,
    OTA_DEVICE_INFO_UUID_BYTES, OTA_DEVICE_INFO_UUID_STR, OTA_FIRMWARE_IDENTITY_UUID,
    OTA_FIRMWARE_IDENTITY_UUID_BYTES, OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_SERVICE_UUID,
    OTA_SERVICE_UUID_BYTES, OTA_SERVICE_UUID_STR,
};
