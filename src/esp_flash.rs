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
use sha2::{Digest, Sha256};

use crate::identity::{ImageHashError, parse_esp_image_total_len};
use crate::ota_engine::OtaFlashBackend;
use crate::partitions::{
    FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, OtaSlot, PartitionRegion, REGION_OTA_0, REGION_OTA_1,
    align_up_sector, align_up_word,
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

    /// Compute the exact `(image_len, sha256)` of the `firmware.bin` currently executing in the
    /// active OTA partition (`ota_0` or `ota_1`), yielding between 4 KB Flash reads.
    ///
    /// Matches `sha256sum firmware.bin` byte-for-byte for both USB-flashed and OTA-flashed images.
    pub async fn compute_active_firmware_sha256(&self) -> Result<(u32, [u8; 32]), EspFlashError> {
        let region = self.slot_region(self.active_slot);
        let total_len = {
            let mut guard = self.flash.lock().await;
            parse_esp_image_total_len(&mut *guard, region.offset, region.size).map_err(|e| {
                match e {
                    ImageHashError::Flash(fe) => EspFlashError::Storage(fe),
                    ImageHashError::InvalidImageHeader => EspFlashError::PartitionTable,
                }
            })?
        };

        #[repr(C, align(4))]
        struct AlignedSector([u8; FLASH_SECTOR_SIZE]);

        let mut buf = AlignedSector([0u8; FLASH_SECTOR_SIZE]);
        let mut hasher = Sha256::new();
        let mut offset: u32 = 0;

        while offset < total_len {
            let remaining = (total_len - offset) as usize;
            let to_read = remaining.min(FLASH_SECTOR_SIZE);
            let aligned_read = align_up_word(to_read);
            {
                let mut guard = self.flash.lock().await;
                ReadNorFlash::read(
                    &mut *guard,
                    region.offset + offset,
                    &mut buf.0[..aligned_read],
                )?;
            }
            hasher.update(&buf.0[..to_read]);
            offset += to_read as u32;
            embassy_futures::yield_now().await;
        }

        Ok((total_len, hasher.finalize().into()))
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

/// Wrapper around [`esp_radio::ble::controller::BleConnector`] that serializes outgoing HCI
/// packets synchronously via [`bt_hci::transport::PacketToController::write_hci`] before handing
/// the pre-serialized frame to the controller.
///
/// Works around an upstream off-by-one bug in `bt-hci 0.10.1`'s `impl WriteHci for &[u8]`
/// (`write_hci_async` writes `self.size()` = `len + 1` instead of `self.len()` for slice
/// parameters such as `LeSetExtAdvData` and `LeSetExtScanResponseData`), which otherwise causes
/// BLE 5.0 Extended Advertising to fail with `Invalid HCI Command Parameters (0x12)`.
pub struct EspBleTransport<'d>(esp_radio::ble::controller::BleConnector<'d>);

impl<'d> EspBleTransport<'d> {
    /// Wrap an initialized [`esp_radio::ble::controller::BleConnector`].
    pub const fn new(inner: esp_radio::ble::controller::BleConnector<'d>) -> Self {
        Self(inner)
    }
}

impl embedded_io::ErrorType for EspBleTransport<'_> {
    type Error = esp_radio::ble::controller::BleConnectorError;
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl embedded_io::ErrorType for SliceWriter<'_> {
    type Error = embedded_io::ErrorKind;
}

impl embedded_io::Write for SliceWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        let end = self.pos.checked_add(data.len()).ok_or(embedded_io::ErrorKind::OutOfMemory)?;
        if end > self.buf.len() {
            return Err(embedded_io::ErrorKind::OutOfMemory);
        }
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

macro_rules! raw_hci_frame {
    ($name:ident, $kind:expr) => {
        struct $name<'a>(&'a [u8]);

        impl bt_hci::transport::PacketToController for $name<'_> {
            const KIND: bt_hci::transport::PacketKind = $kind;

            fn size(&self) -> usize {
                self.0.len()
            }

            fn write_hci<W: embedded_io::Write>(&self, mut writer: W) -> Result<(), W::Error> {
                writer.write_all(self.0)
            }

            async fn write_hci_async<W: embedded_io_async::Write>(
                &self,
                mut writer: W,
            ) -> Result<(), W::Error> {
                writer.write_all(self.0).await
            }
        }
    };
}

raw_hci_frame!(RawCmdFrame, bt_hci::transport::PacketKind::Cmd);
raw_hci_frame!(RawAclFrame, bt_hci::transport::PacketKind::AclData);
raw_hci_frame!(RawSyncFrame, bt_hci::transport::PacketKind::SyncData);
raw_hci_frame!(RawEventFrame, bt_hci::transport::PacketKind::Event);
raw_hci_frame!(RawIsoFrame, bt_hci::transport::PacketKind::IsoData);

impl bt_hci::transport::Transport for EspBleTransport<'_> {
    async fn read<'a, P: bt_hci::transport::PacketToHost<'a>>(
        &self,
        rx: &'a mut [u8],
    ) -> Result<P, Self::Error> {
        bt_hci::transport::Transport::read(&self.0, rx).await
    }

    async fn write<P: bt_hci::transport::PacketToController>(
        &self,
        tx: &P,
    ) -> Result<(), Self::Error> {
        let mut buf = [0u8; 260];
        let mut writer = SliceWriter {
            buf: &mut buf,
            pos: 0,
        };
        tx.write_hci(&mut writer)
            .map_err(|_| esp_radio::ble::controller::BleConnectorError::Unknown)?;
        let len = writer.pos;
        let frame = &buf[..len];
        match P::KIND {
            bt_hci::transport::PacketKind::Cmd => {
                bt_hci::transport::Transport::write(&self.0, &RawCmdFrame(frame)).await
            }
            bt_hci::transport::PacketKind::AclData => {
                bt_hci::transport::Transport::write(&self.0, &RawAclFrame(frame)).await
            }
            bt_hci::transport::PacketKind::SyncData => {
                bt_hci::transport::Transport::write(&self.0, &RawSyncFrame(frame)).await
            }
            bt_hci::transport::PacketKind::Event => {
                bt_hci::transport::Transport::write(&self.0, &RawEventFrame(frame)).await
            }
            bt_hci::transport::PacketKind::IsoData => {
                bt_hci::transport::Transport::write(&self.0, &RawIsoFrame(frame)).await
            }
        }
    }
}
