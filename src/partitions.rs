//! Standard ESPHome / Arduino-ESP32 compatible 4 MB Flash partition geometry, A/B OTA slot
//! definitions, and ESP-IDF chip IDs.
//!
//! These constants mirror [`partitions.csv`](../partitions.csv) and are shared across all
//! supported BLE-capable ESP32 chips (ESP32-C3, ESP32-C6, ESP32-S3, ESP32-C2, ESP32-H2).
//!
//! On ESP32 hardware, [`crate::esp_flash::EspOtaFlashBackend`] and
//! [`crate::esp_flash::find_nvs_region`] always discover the actual partition offsets and sizes
//! dynamically from the on-Flash ESP-IDF partition table so this firmware works out-of-the-box on
//! any standard 4 MB (or larger) ESPHome, Arduino-ESP32, or ESP-IDF OTA partition layout.
//!
//! ## Standard 4 MB Flash Layout Summary (`4 MB = 0x0040_0000`)
//!
//! | Region       | Offset     | Size       | Sectors | Role |
//! | ------------ | ---------- | ---------- | ------- | ---- |
//! | Bootloader   | `0x000000` | `0x008000` | 8       | 2nd-stage ESP-IDF bootloader (32 KB) |
//! | Part. Table  | `0x008000` | `0x001000` | 1       | Partition table binary (4 KB) |
//! | `nvs`        | `0x009000` | `0x005000` | 5       | Standard NVS / application config store (20 KB) |
//! | `otadata`    | `0x00E000` | `0x002000` | 2       | Atomic A/B boot slot selection & rollback (8 KB) |
//! | `app0`/`ota_0` | `0x010000` | `0x1C0000` | 448   | Symmetric OTA application slot 0 (1,792 KB) |
//! | `app1`/`ota_1` | `0x1D0000` | `0x1C0000` | 448   | Symmetric OTA application slot 1 (1,792 KB) |
//! | `spiffs`     | `0x390000` | `0x070000` | 112     | Standard ESPHome/ESP-IDF compatibility slot (448 KB) |

/// Minimum supported SPI Flash capacity in bytes (4 MB).
pub const FLASH_MIN_CAPACITY: u32 = 0x0040_0000;

/// Physical SPI NOR Flash erase sector size in bytes (4 KB).
pub const FLASH_SECTOR_SIZE: usize = 4096;

/// Physical SPI NOR Flash erase sector size as `u32`.
pub const FLASH_SECTOR_SIZE_U32: u32 = 4096;

/// MMU flash-mapping alignment required for ESP32 application partitions (64 KB).
pub const MMU_PAGE_ALIGN: u32 = 0x0001_0000;

/// Offset of the 2nd-stage bootloader region (covers both `0x0000` and `0x1000` chip variants).
pub const BOOTLOADER_OFFSET: u32 = 0x0000_0000;

/// Reserved space for the 2nd-stage bootloader (32 KB).
pub const BOOTLOADER_MAX_SIZE: u32 = 0x0000_8000;

/// Offset of the ESP-IDF partition table (standard `0x8000`).
pub const PARTITION_TABLE_OFFSET: u32 = 0x0000_8000;

/// Size of the partition table sector (4 KB).
pub const PARTITION_TABLE_SIZE: u32 = 0x0000_1000;

/// Offset of the standard `nvs` partition (`data, nvs`).
pub const NVS_OFFSET: u32 = 0x0000_9000;

/// Size of the standard `nvs` partition in ESPHome / Arduino-ESP32 4 MB layouts (20 KB = 5 sectors).
pub const NVS_SIZE: u32 = 0x0000_5000;

/// Minimum `nvs` partition size required for dual-sector atomic config storage (8 KB = 2 sectors).
pub const NVS_MIN_SIZE: u32 = 0x0000_2000;

/// Offset of the standard `otadata` partition (`data, ota`) in ESPHome / Arduino-ESP32 layouts.
pub const OTADATA_OFFSET: u32 = 0x0000_E000;

/// Size of the `otadata` partition (8 KB = 2 sectors for atomic ping-pong switching).
pub const OTADATA_SIZE: u32 = 0x0000_2000;

/// Offset of symmetric application slot 0 (`app, ota_0`, 64 KB aligned).
pub const OTA_0_OFFSET: u32 = 0x0001_0000;

/// Offset of symmetric application slot 1 (`app, ota_1`, 64 KB aligned).
pub const OTA_1_OFFSET: u32 = 0x001D_0000;

/// Capacity of each symmetric OTA application slot (1,792 KB = 1,835,008 bytes).
pub const OTA_SLOT_SIZE: u32 = 0x001C_0000;

/// Offset of the standard ESPHome/ESP-IDF `spiffs` compatibility partition (`data, spiffs`).
pub const SPIFFS_OFFSET: u32 = 0x0039_0000;

/// Size of the `spiffs` compatibility partition (448 KB = 112 sectors).
pub const SPIFFS_SIZE: u32 = 0x0007_0000;

/// Official ESP-IDF image header `chip_id` (`esp_chip_id_t`, bytes `12..14` LE of `0xE9` header).
pub mod chip_id {
    /// ESP32 (`0x0000`).
    pub const ESP32: u16 = 0x0000;
    /// ESP32-S2 (`0x0002`).
    pub const ESP32S2: u16 = 0x0002;
    /// ESP32-C3 (`0x0005`).
    pub const ESP32C3: u16 = 0x0005;
    /// ESP32-S3 (`0x0009`).
    pub const ESP32S3: u16 = 0x0009;
    /// ESP32-C2 (`0x000C`).
    pub const ESP32C2: u16 = 0x000C;
    /// ESP32-C6 (`0x000D`).
    pub const ESP32C6: u16 = 0x000D;
    /// ESP32-H2 (`0x0010`).
    pub const ESP32H2: u16 = 0x0010;
}

/// Returns the expected ESP-IDF `chip_id` for the currently selected Cargo chip feature, or `None`
/// on host builds without a chip feature enabled.
pub const fn current_target_chip_id() -> Option<u16> {
    #[cfg(feature = "esp32c3")]
    {
        return Some(chip_id::ESP32C3);
    }
    #[cfg(feature = "esp32c6")]
    {
        return Some(chip_id::ESP32C6);
    }
    #[cfg(feature = "esp32s3")]
    {
        return Some(chip_id::ESP32S3);
    }
    #[cfg(feature = "esp32c2")]
    {
        return Some(chip_id::ESP32C2);
    }
    #[cfg(feature = "esp32h2")]
    {
        return Some(chip_id::ESP32H2);
    }
    #[cfg(not(any(
        feature = "esp32c3",
        feature = "esp32c6",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32h2",
    )))]
    {
        None
    }
}

/// Descriptor for a contiguous Flash partition region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionRegion {
    /// Start address in SPI Flash (byte offset from 0).
    pub offset: u32,
    /// Size of the partition in bytes.
    pub size: u32,
}

impl PartitionRegion {
    /// Create a new partition region descriptor.
    pub const fn new(offset: u32, size: u32) -> Self {
        Self { offset, size }
    }

    /// Exclusive end byte offset (`offset + size`).
    pub const fn end(&self) -> u32 {
        self.offset + self.size
    }

    /// Returns `true` if both `offset` and `size` are aligned to [`FLASH_SECTOR_SIZE`].
    pub const fn is_sector_aligned(&self) -> bool {
        self.offset % FLASH_SECTOR_SIZE_U32 == 0 && self.size % FLASH_SECTOR_SIZE_U32 == 0
    }

    /// Returns `true` if `offset` is aligned to [`MMU_PAGE_ALIGN`] (64 KB).
    pub const fn is_mmu_aligned(&self) -> bool {
        self.offset % MMU_PAGE_ALIGN == 0
    }

    /// Returns `true` if a relative range `[rel_offset, rel_offset + len)` fits inside this region.
    pub const fn contains_range(&self, rel_offset: u32, len: u32) -> bool {
        match rel_offset.checked_add(len) {
            Some(end) => end <= self.size,
            None => false,
        }
    }

    /// Returns `true` if this region overlaps with `other`.
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.offset < other.end() && other.offset < self.end()
    }
}

/// Standard region descriptor for `nvs` (`0x009000`, 20 KB).
pub const REGION_NVS: PartitionRegion = PartitionRegion::new(NVS_OFFSET, NVS_SIZE);
/// Standard region descriptor for `otadata` (`0x00E000`, 8 KB).
pub const REGION_OTADATA: PartitionRegion = PartitionRegion::new(OTADATA_OFFSET, OTADATA_SIZE);
/// Standard region descriptor for `app0` / `ota_0` (`0x010000`, 1,792 KB).
pub const REGION_OTA_0: PartitionRegion = PartitionRegion::new(OTA_0_OFFSET, OTA_SLOT_SIZE);
/// Standard region descriptor for `app1` / `ota_1` (`0x1D0000`, 1,792 KB).
pub const REGION_OTA_1: PartitionRegion = PartitionRegion::new(OTA_1_OFFSET, OTA_SLOT_SIZE);
/// Standard region descriptor for `spiffs` (`0x390000`, 448 KB).
pub const REGION_SPIFFS: PartitionRegion = PartitionRegion::new(SPIFFS_OFFSET, SPIFFS_SIZE);

/// Symmetric A/B OTA application slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OtaSlot {
    /// Application slot 0 (`ota_0` / `app0`).
    Slot0 = 0,
    /// Application slot 1 (`ota_1` / `app1`).
    Slot1 = 1,
}

impl OtaSlot {
    /// Returns the inactive (target) OTA slot opposite to `self`.
    pub const fn inactive(self) -> Self {
        match self {
            Self::Slot0 => Self::Slot1,
            Self::Slot1 => Self::Slot0,
        }
    }

    /// Numeric slot index (`0` or `1`) as reported in the Device Info characteristic.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Standard Flash region for this slot according to `partitions.csv`.
    pub const fn canonical_region(self) -> PartitionRegion {
        match self {
            Self::Slot0 => REGION_OTA_0,
            Self::Slot1 => REGION_OTA_1,
        }
    }

    /// Standard Flash start offset for this slot.
    pub const fn canonical_offset(self) -> u32 {
        self.canonical_region().offset
    }

    /// Standard capacity in bytes for this slot.
    pub const fn canonical_size(self) -> u32 {
        self.canonical_region().size
    }
}

impl TryFrom<u8> for OtaSlot {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Slot0),
            1 => Ok(Self::Slot1),
            _ => Err(()),
        }
    }
}

/// Rounds `size` upward to the next multiple of [`FLASH_SECTOR_SIZE_U32`] (4 KB).
pub const fn align_up_sector(size: u32) -> u32 {
    let rem = size % FLASH_SECTOR_SIZE_U32;
    if rem == 0 {
        size
    } else {
        size.saturating_add(FLASH_SECTOR_SIZE_U32 - rem)
    }
}

/// Rounds `size` upward to the next 4-byte word boundary (required by ESP32 Flash ROM writes).
pub const fn align_up_word(size: usize) -> usize {
    let rem = size & 3;
    if rem == 0 { size } else { size + (4 - rem) }
}
