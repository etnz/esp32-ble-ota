//! ESP32 SPI Flash OTA backend and shared Flash resource coordination.
//!
//! Available whenever any concrete ESP32 chip feature (`esp32c3`, `esp32c6`, `esp32s3`,
//! `esp32c2`, `esp32h2`) is enabled.
//!
//! ## Shared SPI Flash Coordination
//!
//! Downstream firmwares often persist board/application configuration inside the reserved
//! `app_cfg` partition (`0x3F8000`, 32 KB). Wrap [`FlashStorage`] in [`SharedFlash`] so OTA
//! transfers, [`crate::BondStore`], and downstream `app_cfg` code share the single internal SPI
//! Flash peripheral safely without conflicting borrows or XIP cache corruption.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::{
    self, AppPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType,
};
use esp_storage::{FlashStorage, FlashStorageError};

use crate::ota_engine::OtaFlashBackend;
use crate::partitions::{
    FLASH_SECTOR_SIZE_U32, OtaSlot, PartitionRegion, REGION_OTA_0, REGION_OTA_1, align_up_sector,
};

/// Async mutex sharing the single internal SPI Flash peripheral across OTA, `bond_store`, and
/// downstream `app_cfg` storage.
pub type SharedFlash<'d> = Mutex<CriticalSectionRawMutex, FlashStorage<'d>>;

/// Wrap an [`esp_storage::FlashStorage`] inside a [`SharedFlash`] mutex.
pub const fn new_shared_flash<'d>(flash: FlashStorage<'d>) -> SharedFlash<'d> {
    Mutex::new(flash)
}

/// Errors produced by [`EspOtaFlashBackend`] and ESP32 OTA helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspFlashError {
    /// Low-level SPI Flash ROM error.
    Storage(FlashStorageError),
    /// Partition table or `otadata` parsing/update error.
    PartitionTable,
    /// Attempted Flash access outside the target OTA partition bounds.
    OutOfBounds,
}

impl From<FlashStorageError> for EspFlashError {
    fn from(value: FlashStorageError) -> Self {
        Self::Storage(value)
    }
}

/// Concrete ESP32 [`OtaFlashBackend`] backed by [`SharedFlash`] and `esp-bootloader-esp-idf`.
///
/// - Enforces strict bounds checking against the `ota_0` and `ota_1` partition table entries so
///   `bond_store` and `app_cfg` can never be touched by an OTA transfer.
/// - Yields to the Embassy executor after every 4 KB sector erase so BLE connection supervision
///   timers remain healthy during Flash erasures.
pub struct EspOtaFlashBackend<'a, 'd> {
    flash: &'a SharedFlash<'d>,
    active_slot: OtaSlot,
    slot0: PartitionRegion,
    slot1: PartitionRegion,
}

impl<'a, 'd> EspOtaFlashBackend<'a, 'd> {
    /// Inspect the on-Flash ESP-IDF partition table and `otadata` partition to initialize the
    /// OTA backend.
    ///
    /// Falls back to canonical `partitions.csv` offsets if the active slot cannot be read from
    /// an uninitialized `otadata` sector (defaulting to [`OtaSlot::Slot0`]).
    pub async fn new(flash: &'a SharedFlash<'d>) -> Result<Self, EspFlashError> {
        let mut guard = flash.lock().await;
        let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
        let pt = partitions::read_partition_table(&mut guard, &mut pt_buf)
            .map_err(|_| EspFlashError::PartitionTable)?;

        let mut slot0 = REGION_OTA_0;
        let mut slot1 = REGION_OTA_1;

        if let Ok(Some(p0)) = pt.find_partition(PartitionType::App(AppPartitionSubType::Ota0)) {
            slot0 = PartitionRegion::new(p0.offset(), p0.len());
        }
        if let Ok(Some(p1)) = pt.find_partition(PartitionType::App(AppPartitionSubType::Ota1)) {
            slot1 = PartitionRegion::new(p1.offset(), p1.len());
        }

        let active_slot = match pt.booted_partition() {
            Ok(Some(booted)) => match booted.partition_type() {
                PartitionType::App(AppPartitionSubType::Ota1) => OtaSlot::Slot1,
                _ => OtaSlot::Slot0,
            },
            _ => {
                // Fall back to otadata selection if booted partition cannot be determined.
                let mut pt_buf2 = [0u8; PARTITION_TABLE_MAX_LEN];
                match OtaUpdater::new(&mut guard, &mut pt_buf2) {
                    Ok(mut updater) => match updater.selected_partition() {
                        Ok(AppPartitionSubType::Ota1) => OtaSlot::Slot1,
                        _ => OtaSlot::Slot0,
                    },
                    Err(_) => OtaSlot::Slot0,
                }
            }
        };

        Ok(Self {
            flash,
            active_slot,
            slot0,
            slot1,
        })
    }

    /// Returns the discovered Flash region for the specified OTA slot.
    pub const fn slot_region(&self, slot: OtaSlot) -> PartitionRegion {
        match slot {
            OtaSlot::Slot0 => self.slot0,
            OtaSlot::Slot1 => self.slot1,
        }
    }
}

impl<'a, 'd> OtaFlashBackend for EspOtaFlashBackend<'a, 'd> {
    type Error = EspFlashError;

    fn active_slot(&mut self) -> Result<OtaSlot, Self::Error> {
        Ok(self.active_slot)
    }

    fn slot_capacity(&self, slot: OtaSlot) -> u32 {
        self.slot_region(slot).size
    }

    async fn erase_slot(&mut self, slot: OtaSlot, size: u32) -> Result<(), Self::Error> {
        let region = self.slot_region(slot);
        let erase_len = align_up_sector(size);
        if !region.contains_range(0, erase_len) {
            return Err(EspFlashError::OutOfBounds);
        }

        let mut rel: u32 = 0;
        while rel < erase_len {
            let start = region.offset + rel;
            let end = start + FLASH_SECTOR_SIZE_U32;
            {
                let mut guard = self.flash.lock().await;
                NorFlash::erase(&mut *guard, start, end)?;
            }
            rel += FLASH_SECTOR_SIZE_U32;
            // Yield between 4 KB sector erasures (~30-50 ms each) so the BLE stack services
            // link-layer connection events without supervision timeout.
            embassy_futures::yield_now().await;
        }
        Ok(())
    }

    async fn write_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        data: &[u8],
    ) -> Result<(), Self::Error> {
        let region = self.slot_region(slot);
        if !region.contains_range(offset, data.len() as u32) {
            return Err(EspFlashError::OutOfBounds);
        }

        {
            let mut guard = self.flash.lock().await;
            NorFlash::write(&mut *guard, region.offset + offset, data)?;
        }
        embassy_futures::yield_now().await;
        Ok(())
    }

    async fn read_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), Self::Error> {
        let region = self.slot_region(slot);
        if !region.contains_range(offset, buf.len() as u32) {
            return Err(EspFlashError::OutOfBounds);
        }

        let mut guard = self.flash.lock().await;
        ReadNorFlash::read(&mut *guard, region.offset + offset, buf)?;
        Ok(())
    }

    async fn activate_slot(&mut self, slot: OtaSlot) -> Result<(), Self::Error> {
        let mut guard = self.flash.lock().await;
        let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
        let mut updater =
            OtaUpdater::new(&mut guard, &mut pt_buf).map_err(|_| EspFlashError::PartitionTable)?;

        let target_subtype = match slot {
            OtaSlot::Slot0 => AppPartitionSubType::Ota0,
            OtaSlot::Slot1 => AppPartitionSubType::Ota1,
        };

        let mut ota = updater
            .ota_data()
            .map_err(|_| EspFlashError::PartitionTable)?;
        ota.set_current_app_partition(target_subtype)
            .map_err(|_| EspFlashError::PartitionTable)?;
        ota.set_current_ota_state(OtaImageState::New)
            .map_err(|_| EspFlashError::PartitionTable)?;
        Ok(())
    }
}

/// Confirm the currently running OTA slot as [`OtaImageState::Valid`] if the bootloader marked it
/// `PendingVerify`.
///
/// Downstream firmwares (and `ble-ota-bootstrap`) should call this once core initialization
/// succeeds so rollback-enabled bootloaders do not revert the image on the next reset.
pub async fn mark_running_firmware_valid(flash: &SharedFlash<'_>) -> Result<(), EspFlashError> {
    let mut guard = flash.lock().await;
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let mut updater =
        OtaUpdater::new(&mut guard, &mut pt_buf).map_err(|_| EspFlashError::PartitionTable)?;
    if let Ok(OtaImageState::PendingVerify) = updater.current_ota_state() {
        updater
            .set_current_ota_state(OtaImageState::Valid)
            .map_err(|_| EspFlashError::PartitionTable)?;
    }
    Ok(())
}

/// Perform a clean SoC software reset after `COMMIT_OK` has been transmitted.
pub fn software_reset() -> ! {
    esp_hal::system::software_reset()
}
