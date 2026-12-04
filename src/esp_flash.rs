//! ESP32 SPI Flash OTA backend, dynamic partition discovery, atomic `otadata` rollback control,
//! and shared Flash resource coordination.
//!
//! Available whenever any concrete ESP32 chip feature (`esp32c3`, `esp32c6`, `esp32s3`,
//! `esp32c2`, `esp32h2`) is enabled.
//!
//! ## Shared SPI Flash Coordination
//!
//! Downstream firmwares persist application configuration inside the standard `nvs` partition
//! discovered dynamically via [`find_nvs_region`]. Wrap [`FlashStorage`] in [`SharedFlash`] so
//! OTA transfers and downstream `nvs` storage share the single internal SPI Flash peripheral
//! safely without conflicting borrows or XIP cache corruption.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use esp_bootloader_esp_idf::partitions::{
    self, AppPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType,
};
use esp_storage::{FlashStorage, FlashStorageError};
use sha2::{Digest, Sha256};

use crate::identity::{ImageHashError, parse_esp_image_total_len};
use crate::ota_engine::OtaFlashBackend;
use crate::otadata::{
    OTADATA_ENTRY_LEN, OTADATA_SECTOR0_OFFSET, OTADATA_SECTOR1_OFFSET, OtaSelectEntryRaw,
    OtaStateValue, active_otadata_sector, compute_next_otadata_write,
};
use crate::partitions::{
    FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, OTADATA_SIZE, OtaSlot, PartitionRegion,
    align_up_word, current_target_chip_id,
};

/// Async mutex sharing the single internal SPI Flash peripheral across OTA and downstream `nvs`
/// configuration storage.
pub type SharedFlash<'d> = Mutex<CriticalSectionRawMutex, FlashStorage<'d>>;

/// Wrap an [`esp_storage::FlashStorage`] inside a [`SharedFlash`] mutex.
pub const fn new_shared_flash<'d>(flash: FlashStorage<'d>) -> SharedFlash<'d> {
    Mutex::new(flash)
}

/// Errors produced by [`EspOtaFlashBackend`] and ESP32 OTA / partition helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspFlashError {
    /// Low-level SPI Flash ROM error.
    Storage(FlashStorageError),
    /// Partition table is missing, corrupt, or lacks required `ota_0`, `ota_1`, `otadata`, or `nvs`.
    PartitionTable,
    /// Attempted Flash access outside the target OTA partition bounds.
    OutOfBounds,
}

impl From<FlashStorageError> for EspFlashError {
    fn from(value: FlashStorageError) -> Self {
        Self::Storage(value)
    }
}

/// Find a partition entry by raw ESP-IDF `(type, subtype)` without calling `entry.partition_type()`
/// on unrelated rows (so pre-existing third-party tables with custom subtypes such as `0x99`
/// `eeprom` never trigger a panic inside `esp-bootloader-esp-idf`).
fn find_raw_partition(
    pt: &partitions::PartitionTable<'_>,
    raw_type: u8,
    raw_subtype: u8,
) -> Option<PartitionRegion> {
    pt.iter()
        .find(|e| e.raw_type() == raw_type && e.raw_subtype() == raw_subtype)
        .map(|e| PartitionRegion::new(e.offset(), e.len()))
}

const RAW_TYPE_APP: u8 = 0x00;
const RAW_TYPE_DATA: u8 = 0x01;
const RAW_SUBTYPE_APP_OTA0: u8 = 0x10;
const RAW_SUBTYPE_APP_OTA1: u8 = 0x11;
const RAW_SUBTYPE_DATA_OTA: u8 = 0x00;
const RAW_SUBTYPE_DATA_NVS: u8 = 0x02;

/// Dynamically discover the `nvs` (`data, nvs`) partition region from the on-Flash ESP-IDF
/// partition table.
///
/// Works uniformly across ESPHome (20 KB at `0x9000`), ESP-IDF `partitions_two_ota.csv`
/// (16 KB at `0x9000`), and any custom partition table.
pub async fn find_nvs_region(flash: &SharedFlash<'_>) -> Result<PartitionRegion, EspFlashError> {
    let mut guard = flash.lock().await;
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let pt = partitions::read_partition_table(&mut guard, &mut pt_buf)
        .map_err(|_| EspFlashError::PartitionTable)?;
    find_raw_partition(&pt, RAW_TYPE_DATA, RAW_SUBTYPE_DATA_NVS).ok_or(EspFlashError::PartitionTable)
}

/// Discover the `otadata` (`data, ota`) partition region (must be 8 KB).
fn find_otadata_region_sync(
    guard: &mut FlashStorage<'_>,
) -> Result<PartitionRegion, EspFlashError> {
    let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let pt = partitions::read_partition_table(guard, &mut pt_buf)
        .map_err(|_| EspFlashError::PartitionTable)?;
    let otadata = find_raw_partition(&pt, RAW_TYPE_DATA, RAW_SUBTYPE_DATA_OTA)
        .ok_or(EspFlashError::PartitionTable)?;
    if otadata.size != OTADATA_SIZE {
        return Err(EspFlashError::PartitionTable);
    }
    Ok(otadata)
}

/// Read both 32-byte `otadata` records from `otadata_region`.
fn read_otadata_entries(
    guard: &mut FlashStorage<'_>,
    otadata_region: PartitionRegion,
) -> Result<(Option<OtaSelectEntryRaw>, Option<OtaSelectEntryRaw>), EspFlashError> {
    let mut raw0 = [0u8; OTADATA_ENTRY_LEN];
    let mut raw1 = [0u8; OTADATA_ENTRY_LEN];
    ReadNorFlash::read(guard, otadata_region.offset + OTADATA_SECTOR0_OFFSET, &mut raw0)?;
    ReadNorFlash::read(guard, otadata_region.offset + OTADATA_SECTOR1_OFFSET, &mut raw1)?;
    Ok((
        OtaSelectEntryRaw::decode(&raw0),
        OtaSelectEntryRaw::decode(&raw1),
    ))
}

/// Concrete ESP32 [`OtaFlashBackend`] backed by [`SharedFlash`] and dynamic partition table lookup.
///
/// - Requires valid `ota_0`, `ota_1`, and `otadata` partitions in the on-Flash partition table
///   (never falls back silently to hardcoded addresses).
/// - Enforces strict bounds checking against the discovered partition entries so `nvs`,
///   `otadata`, and any other partitions can never be touched by an OTA transfer.
/// - Yields to the Embassy executor after every 4 KB sector erase/write so BLE connection
///   supervision timers remain healthy.
pub struct EspOtaFlashBackend<'a, 'd> {
    flash: &'a SharedFlash<'d>,
    active_slot: OtaSlot,
    target_slot: OtaSlot,
    booted_region: PartitionRegion,
    slot0: PartitionRegion,
    slot1: PartitionRegion,
    otadata: PartitionRegion,
}

impl<'a, 'd> EspOtaFlashBackend<'a, 'd> {
    /// Inspect the on-Flash ESP-IDF partition table and `otadata` partition to initialize the
    /// OTA backend.
    ///
    /// Returns [`EspFlashError::PartitionTable`] if `ota_0`, `ota_1`, or `otadata` is missing.
    pub async fn new(flash: &'a SharedFlash<'d>) -> Result<Self, EspFlashError> {
        let (active_slot, target_slot, booted_region, slot0, slot1, otadata) = {
            let mut guard = flash.lock().await;
            let mut pt_buf = [0u8; PARTITION_TABLE_MAX_LEN];
            let pt = partitions::read_partition_table(&mut guard, &mut pt_buf)
                .map_err(|_| EspFlashError::PartitionTable)?;

            let slot0 = find_raw_partition(&pt, RAW_TYPE_APP, RAW_SUBTYPE_APP_OTA0)
                .ok_or(EspFlashError::PartitionTable)?;
            let slot1 = find_raw_partition(&pt, RAW_TYPE_APP, RAW_SUBTYPE_APP_OTA1)
                .ok_or(EspFlashError::PartitionTable)?;
            let otadata = find_raw_partition(&pt, RAW_TYPE_DATA, RAW_SUBTYPE_DATA_OTA)
                .ok_or(EspFlashError::PartitionTable)?;

            if otadata.size != OTADATA_SIZE {
                return Err(EspFlashError::PartitionTable);
            }

            // Determine the actually running partition via MMU mapping first, then fall back to
            // otadata only if MMU lookup fails.
            let booted = pt.booted_partition().ok().flatten();
            drop(pt);

            let (active_slot, target_slot, booted_region) = match booted {
                Some(entry) => match entry.partition_type() {
                    PartitionType::App(AppPartitionSubType::Ota0) => {
                        (OtaSlot::Slot0, OtaSlot::Slot1, slot0)
                    }
                    PartitionType::App(AppPartitionSubType::Ota1) => {
                        (OtaSlot::Slot1, OtaSlot::Slot0, slot1)
                    }
                    // If running from a `factory` partition (e.g., standard ESP-IDF table), write
                    // the first OTA update into `ota_0`.
                    PartitionType::App(AppPartitionSubType::Factory) => (
                        OtaSlot::Slot0,
                        OtaSlot::Slot0,
                        PartitionRegion::new(entry.offset(), entry.len()),
                    ),
                    _ => return Err(EspFlashError::PartitionTable),
                },
                None => {
                    let (e0, e1) = read_otadata_entries(&mut guard, otadata)?;
                    let active = active_otadata_sector(e0, e1)
                        .map(|(_, e)| e.selected_slot())
                        .unwrap_or(OtaSlot::Slot0);
                    let region = match active {
                        OtaSlot::Slot0 => slot0,
                        OtaSlot::Slot1 => slot1,
                    };
                    (active, active.inactive(), region)
                }
            };

            (active_slot, target_slot, booted_region, slot0, slot1, otadata)
        };

        Ok(Self {
            flash,
            active_slot,
            target_slot,
            booted_region,
            slot0,
            slot1,
            otadata,
        })
    }

    /// Returns the discovered Flash region for the specified OTA slot.
    pub const fn slot_region(&self, slot: OtaSlot) -> PartitionRegion {
        match slot {
            OtaSlot::Slot0 => self.slot0,
            OtaSlot::Slot1 => self.slot1,
        }
    }

    /// Returns the discovered `otadata` Flash region.
    pub const fn otadata_region(&self) -> PartitionRegion {
        self.otadata
    }

    /// Compute the exact `(image_len, sha256)` of the `firmware.bin` currently executing in the
    /// booted partition (`ota_0`, `ota_1`, or `factory`), yielding between 4 KB Flash reads.
    ///
    /// Matches `sha256sum firmware.bin` byte-for-byte for both USB-flashed and OTA-flashed images.
    pub async fn compute_active_firmware_sha256(&self) -> Result<(u32, [u8; 32]), EspFlashError> {
        let region = self.booted_region;
        let total_len = {
            let mut guard = self.flash.lock().await;
            parse_esp_image_total_len(&mut *guard, region.offset, region.size).map_err(|e| {
                match e {
                    ImageHashError::Flash(fe) => EspFlashError::Storage(fe),
                    _ => EspFlashError::PartitionTable,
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

    fn target_slot(&mut self) -> Result<OtaSlot, Self::Error> {
        Ok(self.target_slot)
    }

    fn slot_capacity(&self, slot: OtaSlot) -> u32 {
        self.slot_region(slot).size
    }

    fn expected_chip_id(&self) -> Option<u16> {
        current_target_chip_id()
    }

    async fn erase_sector(&mut self, slot: OtaSlot, offset: u32) -> Result<(), Self::Error> {
        let region = self.slot_region(slot);
        if offset % FLASH_SECTOR_SIZE_U32 != 0
            || !region.contains_range(offset, FLASH_SECTOR_SIZE_U32)
        {
            return Err(EspFlashError::OutOfBounds);
        }

        let start = region.offset + offset;
        let end = start + FLASH_SECTOR_SIZE_U32;
        {
            let mut guard = self.flash.lock().await;
            NorFlash::erase(&mut *guard, start, end)?;
        }
        embassy_futures::yield_now().await;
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
        let (e0, e1) = read_otadata_entries(&mut guard, self.otadata)?;
        let (rel_sector, next_entry) = compute_next_otadata_write(e0, e1, slot);

        let sector_addr = self.otadata.offset + rel_sector;
        let encoded = next_entry.encode();

        // Single atomic erase + write into the inactive otadata sector: both the incremented
        // `ota_seq` and `OtaStateValue::New` land together with zero intermediate stale window.
        NorFlash::erase(&mut *guard, sector_addr, sector_addr + FLASH_SECTOR_SIZE_U32)?;
        NorFlash::write(&mut *guard, sector_addr, &encoded)?;
        Ok(())
    }
}

/// Query the [`OtaStateValue`] of the currently active `otadata` entry.
///
/// Returns `Ok(OtaStateValue::Undefined)` if `otadata` has not yet been programmed (e.g., initial
/// USB flash before the first OTA update).
pub async fn running_ota_state(flash: &SharedFlash<'_>) -> Result<OtaStateValue, EspFlashError> {
    let mut guard = flash.lock().await;
    let otadata = find_otadata_region_sync(&mut guard)?;
    let (e0, e1) = read_otadata_entries(&mut guard, otadata)?;
    Ok(active_otadata_sector(e0, e1)
        .map(|(_, entry)| entry.ota_state)
        .unwrap_or(OtaStateValue::Undefined))
}

/// Returns `true` if the bootloader marked the currently running slot as
/// [`OtaStateValue::PendingVerify`] (i.e., first boot after an OTA update under a
/// rollback-enabled bootloader).
pub async fn is_pending_verify(flash: &SharedFlash<'_>) -> Result<bool, EspFlashError> {
    Ok(running_ota_state(flash).await? == OtaStateValue::PendingVerify)
}

/// Confirm the currently running OTA slot as [`OtaStateValue::Valid`] if the bootloader marked it
/// [`OtaStateValue::PendingVerify`].
///
/// **Important:** Call this ONLY AFTER critical subsystems (Flash, NVS/config, BLE stack, and
/// initial BLE advertising) have initialized cleanly — never at the very first line of `main()`.
///
/// Returns `Ok(true)` if the slot transitioned `PendingVerify -> Valid`, or `Ok(false)` if no
/// confirmation was required (e.g. already `Valid`, or initial USB flash).
pub async fn mark_running_firmware_valid(flash: &SharedFlash<'_>) -> Result<bool, EspFlashError> {
    let mut guard = flash.lock().await;
    let otadata = find_otadata_region_sync(&mut guard)?;
    let (e0, e1) = read_otadata_entries(&mut guard, otadata)?;
    let Some((sector_idx, mut entry)) = active_otadata_sector(e0, e1) else {
        return Ok(false);
    };
    if entry.ota_state != OtaStateValue::PendingVerify {
        return Ok(false);
    }

    entry.ota_state = OtaStateValue::Valid;
    let rel_offset = if sector_idx == 0 {
        OTADATA_SECTOR0_OFFSET
    } else {
        OTADATA_SECTOR1_OFFSET
    };
    let sector_addr = otadata.offset + rel_offset;
    let encoded = entry.encode();
    NorFlash::erase(&mut *guard, sector_addr, sector_addr + FLASH_SECTOR_SIZE_U32)?;
    NorFlash::write(&mut *guard, sector_addr, &encoded)?;
    Ok(true)
}

/// Mark the currently running OTA slot as [`OtaStateValue::Invalid`] and perform an immediate
/// software reset so the rollback-enabled bootloader reverts to the previously working slot.
///
/// Returns `Err(EspFlashError::PartitionTable)` if no active `otadata` entry exists to invalidate.
pub async fn mark_running_firmware_invalid_and_reboot(
    flash: &SharedFlash<'_>,
) -> Result<core::convert::Infallible, EspFlashError> {
    {
        let mut guard = flash.lock().await;
        let otadata = find_otadata_region_sync(&mut guard)?;
        let (e0, e1) = read_otadata_entries(&mut guard, otadata)?;
        let Some((sector_idx, mut entry)) = active_otadata_sector(e0, e1) else {
            return Err(EspFlashError::PartitionTable);
        };

        entry.ota_state = OtaStateValue::Invalid;
        let rel_offset = if sector_idx == 0 {
            OTADATA_SECTOR0_OFFSET
        } else {
            OTADATA_SECTOR1_OFFSET
        };
        let sector_addr = otadata.offset + rel_offset;
        let encoded = entry.encode();
        NorFlash::erase(&mut *guard, sector_addr, sector_addr + FLASH_SECTOR_SIZE_U32)?;
        NorFlash::write(&mut *guard, sector_addr, &encoded)?;
    }
    software_reset()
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
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(embedded_io::ErrorKind::OutOfMemory)?;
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
        let mut buf = [0u8; 520];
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
