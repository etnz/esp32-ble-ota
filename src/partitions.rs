//! Canonical 4 MB Flash partition geometry and A/B OTA slot definitions.
//!
//! These constants mirror [`partitions.csv`](../partitions.csv) and are shared across all
//! supported BLE-capable ESP32 chips (ESP32-C3, ESP32-C6, ESP32-S3, ESP32-C2, ESP32-H2).
//!
//! ## Flash Layout Summary (`4 MB = 0x0040_0000`)
//!
//! | Region       | Offset     | Size       | Sectors | Role |
//! | ------------ | ---------- | ---------- | ------- | ---- |
//! | Bootloader   | `0x000000` | `0x008000` | 8       | 2nd-stage ESP-IDF bootloader (32 KB) |
//! | Part. Table  | `0x008000` | `0x001000` | 1       | Partition table binary (4 KB) |
//! | `otadata`    | `0x009000` | `0x002000` | 2       | Atomic A/B boot slot selection (8 KB) |
//! | *(Gap)*      | `0x00B000` | `0x005000` | 5       | Alignment gap for 64 KB MMU page alignment |
//! | `ota_0`      | `0x010000` | `0x1F0000` | 496     | Symmetric OTA application slot 0 (1,984 KB) |
//! | `ota_1`      | `0x200000` | `0x1F0000` | 496     | Symmetric OTA application slot 1 (1,984 KB) |
//! | `bond_store` | `0x3F0000` | `0x008000` | 8       | Persistent 32-peer BLE bond storage (32 KB) |
//! | `app_cfg`    | `0x3F8000` | `0x008000` | 8       | Reserved for downstream firmware (32 KB, untouched) |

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

/// Offset of the `otadata` partition (`data, ota`).
pub const OTADATA_OFFSET: u32 = 0x0000_9000;

/// Size of the `otadata` partition (8 KB = 2 sectors for atomic ping-pong switching).
pub const OTADATA_SIZE: u32 = 0x0000_2000;

/// Offset of symmetric application slot 0 (`app, ota_0`, 64 KB aligned).
pub const OTA_0_OFFSET: u32 = 0x0001_0000;

/// Offset of symmetric application slot 1 (`app, ota_1`, 64 KB aligned).
pub const OTA_1_OFFSET: u32 = 0x0020_0000;

/// Capacity of each symmetric OTA application slot (1,984 KB = 2,031,616 bytes).
pub const OTA_SLOT_SIZE: u32 = 0x001F_0000;

/// Offset of the dedicated BLE bond storage partition (`data, 0x80`).
pub const BOND_STORE_OFFSET: u32 = 0x003F_0000;

/// Size of `bond_store` (32 KB = 8 sectors: dual 16 KB atomic banks).
pub const BOND_STORE_SIZE: u32 = 0x0000_8000;

/// Offset of the reserved downstream configuration partition (`data, 0x81`).
///
/// `esp32-ble-ota` never reads, writes, or erases this region.
pub const APP_CFG_OFFSET: u32 = 0x003F_8000;

/// Size of `app_cfg` (32 KB = 8 sectors).
pub const APP_CFG_SIZE: u32 = 0x0000_8000;

/// ESP-IDF data partition subtype for `bond_store` (`data, undefined` = `0x06`).
pub const BOND_STORE_SUBTYPE: u8 = 0x06;

/// ESP-IDF data partition subtype for `app_cfg` (`data, undefined` = `0x06`).
pub const APP_CFG_SUBTYPE: u8 = 0x06;

/// Maximum number of simultaneous persistent BLE peer bonds supported in `bond_store`.
pub const MAX_BONDS: usize = 32;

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

/// Canonical region descriptors matching `partitions.csv`.
pub const REGION_OTADATA: PartitionRegion = PartitionRegion::new(OTADATA_OFFSET, OTADATA_SIZE);
/// Canonical region descriptor for `ota_0`.
pub const REGION_OTA_0: PartitionRegion = PartitionRegion::new(OTA_0_OFFSET, OTA_SLOT_SIZE);
/// Canonical region descriptor for `ota_1`.
pub const REGION_OTA_1: PartitionRegion = PartitionRegion::new(OTA_1_OFFSET, OTA_SLOT_SIZE);
/// Canonical region descriptor for `bond_store`.
pub const REGION_BOND_STORE: PartitionRegion =
    PartitionRegion::new(BOND_STORE_OFFSET, BOND_STORE_SIZE);
/// Canonical region descriptor for `app_cfg` (reserved for downstream firmwares).
pub const REGION_APP_CFG: PartitionRegion = PartitionRegion::new(APP_CFG_OFFSET, APP_CFG_SIZE);

/// Symmetric A/B OTA application slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OtaSlot {
    /// Application slot 0 (`ota_0` at `0x010000`).
    Slot0 = 0,
    /// Application slot 1 (`ota_1` at `0x200000`).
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

    /// Canonical Flash region for this slot according to `partitions.csv`.
    pub const fn canonical_region(self) -> PartitionRegion {
        match self {
            Self::Slot0 => REGION_OTA_0,
            Self::Slot1 => REGION_OTA_1,
        }
    }

    /// Canonical Flash start offset for this slot.
    pub const fn canonical_offset(self) -> u32 {
        self.canonical_region().offset
    }

    /// Canonical capacity in bytes for this slot.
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
