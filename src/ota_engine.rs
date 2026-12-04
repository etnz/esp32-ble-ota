//! Synchronized, resumable, CRC-checked 4 KB windowed OTA transfer engine with
//! ESP-IDF image validation, SHA-256 verification, and atomic A/B slot switching.
//!
//! This module is completely independent of ESP32 hardware registers through the
//! [`OtaFlashBackend`] trait, enabling full end-to-end host unit and integration testing.

use embassy_time::{Duration, Instant};
use sha2::{Digest, Sha256};

use crate::identity::{
    ESP_IMAGE_CHECKSUM_MAGIC, ESP_IMAGE_HASH_TRAILER_LEN, ESP_IMAGE_HEADER_LEN,
    ESP_IMAGE_HEADER_MAGIC, ESP_IMAGE_MAX_SEGMENTS, ESP_IMAGE_SEGMENT_HEADER_LEN,
};
use crate::partitions::{
    FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, OtaSlot, align_up_sector, align_up_word,
};
use crate::protocol::{
    ControlCommand, ControlNotification, DEFAULT_TRANSFER_TIMEOUT_SECS, DeviceInfo, OtaErrorCode,
    WINDOW_SIZE, crc32_ieee,
};
use crate::state::{OtaState, OtaStateChannel};

/// Word-aligned 4 KB transfer window buffer (prevents stack copies in ESP32 Flash ROM calls).
#[repr(C, align(4))]
struct AlignedWindowBuf {
    bytes: [u8; WINDOW_SIZE],
}

impl AlignedWindowBuf {
    const fn new() -> Self {
        Self {
            bytes: [0xFF; WINDOW_SIZE],
        }
    }
}

/// Hardware-abstracted backend for A/B OTA Flash slots and atomic `otadata` boot switching.
#[allow(async_fn_in_trait)]
pub trait OtaFlashBackend {
    /// Backend-specific Flash or partition error type.
    type Error;

    /// Returns the currently executing OTA application slot (`Slot0` or `Slot1`).
    fn active_slot(&mut self) -> Result<OtaSlot, Self::Error>;

    /// Returns the target inactive slot to write the next OTA update into.
    ///
    /// Defaults to `active_slot().inactive()`; backends booted from a `factory` partition
    /// override this to target [`OtaSlot::Slot0`].
    fn target_slot(&mut self) -> Result<OtaSlot, Self::Error> {
        Ok(self.active_slot()?.inactive())
    }

    /// Returns the maximum capacity in bytes of the specified OTA slot.
    fn slot_capacity(&self, slot: OtaSlot) -> u32;

    /// Expected ESP-IDF `chip_id` for images flashed onto this device (`None` skips chip-ID check).
    fn expected_chip_id(&self) -> Option<u16> {
        None
    }

    /// Erase a single 4 KB sector at relative `offset` (4 KB aligned) inside `slot`.
    async fn erase_sector(&mut self, slot: OtaSlot, offset: u32) -> Result<(), Self::Error>;

    /// Erase `size` bytes (rounded up to 4 KB sectors) at the start of `slot`.
    ///
    /// Used when `OtaEngineConfig::erase_full_slot` is enabled; the default lazy per-window erase
    /// calls [`Self::erase_sector`] just-in-time before writing each validated window.
    async fn erase_slot(&mut self, slot: OtaSlot, size: u32) -> Result<(), Self::Error> {
        let erase_len = align_up_sector(size);
        let mut off = 0u32;
        while off < erase_len {
            self.erase_sector(slot, off).await?;
            off += FLASH_SECTOR_SIZE_U32;
        }
        Ok(())
    }

    /// Write `data` (length is word-aligned) at `offset` bytes from the start of `slot`.
    async fn write_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        data: &[u8],
    ) -> Result<(), Self::Error>;

    /// Read `buf.len()` bytes at `offset` bytes from the start of `slot`.
    async fn read_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), Self::Error>;

    /// Atomically update `otadata` so `slot` is booted on the next reset with `OtaImageState::New`.
    async fn activate_slot(&mut self, slot: OtaSlot) -> Result<(), Self::Error>;
}

/// Configuration options for [`OtaEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaEngineConfig {
    /// Inactivity timeout during an active transfer before pausing back to `Idle`.
    pub transfer_timeout: Duration,
    /// When `false` (default), each 4 KB sector is erased lazily right before writing its
    /// CRC-verified window — eliminating the 15–25 s upfront `START` stall and preserving
    /// disconnect resume. When `true`, `START` erases the entire slot upfront.
    pub erase_full_slot: bool,
    /// When `true` (default), `COMMIT` validates the ESP-IDF `0xE9` header, `chip_id`, segments,
    /// XOR checksum, and appended SHA-256 trailer before switching `otadata`.
    pub validate_esp_image: bool,
}

impl Default for OtaEngineConfig {
    fn default() -> Self {
        Self {
            transfer_timeout: Duration::from_secs(DEFAULT_TRANSFER_TIMEOUT_SECS),
            erase_full_slot: false,
            validate_esp_image: true,
        }
    }
}

/// Result returned by [`OtaEngine::handle_control_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlOutcome {
    /// Notification to transmit to the central via the Control Point characteristic.
    pub notification: ControlNotification,
    /// `true` once `COMMIT_OK` has been produced and the device should perform a clean reset
    /// after flushing the notification over BLE.
    pub should_reboot: bool,
}

/// Persisted-in-RAM checkpoint enabling instant resume after a BLE disconnect or timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResumeCheckpoint {
    target_slot: OtaSlot,
    image_size: u32,
    expected_sha256: [u8; 32],
    bytes_written: u32,
}

#[derive(Debug, Clone, Copy)]
enum Session {
    Idle,
    Receiving {
        target_slot: OtaSlot,
        image_size: u32,
        expected_sha256: [u8; 32],
        bytes_written: u32,
        window_len: usize,
        window_overflowed: bool,
        pre_erased: bool,
        last_activity: Instant,
    },
    RebootPending,
}

/// Stateful, resumable, CRC-checked 4 KB windowed OTA update engine.
pub struct OtaEngine<B> {
    backend: B,
    config: OtaEngineConfig,
    session: Session,
    checkpoint: Option<ResumeCheckpoint>,
    window: AlignedWindowBuf,
}

impl<B: OtaFlashBackend> OtaEngine<B> {
    /// Create a new `OtaEngine` in the `Idle` state.
    pub const fn new(backend: B, config: OtaEngineConfig) -> Self {
        Self {
            backend,
            config,
            session: Session::Idle,
            checkpoint: None,
            window: AlignedWindowBuf::new(),
        }
    }

    /// Borrow the underlying Flash backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrow the underlying Flash backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Returns `true` if an OTA transfer is currently active.
    pub fn is_active(&self) -> bool {
        matches!(self.session, Session::Receiving { .. })
    }

    /// Returns `true` if `COMMIT` succeeded and the device is awaiting a clean reset.
    pub fn is_reboot_pending(&self) -> bool {
        matches!(self.session, Session::RebootPending)
    }

    /// Build the current [`DeviceInfo`] metadata for the Device Info characteristic.
    pub fn device_info(&mut self) -> Result<DeviceInfo, OtaErrorCode> {
        let active = self
            .backend
            .active_slot()
            .map_err(|_| OtaErrorCode::FlashError)?;
        let target = self
            .backend
            .target_slot()
            .map_err(|_| OtaErrorCode::FlashError)?;
        let target_capacity = self.backend.slot_capacity(target);
        Ok(DeviceInfo::new(active, target_capacity))
    }

    /// Handle a write to the **Control Point** characteristic (`START`, `WINDOW_END`, `COMMIT`, `ABORT`).
    pub async fn handle_control_write<const N: usize>(
        &mut self,
        payload: &[u8],
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> ControlOutcome {
        let cmd = match ControlCommand::decode(payload) {
            Ok(cmd) => cmd,
            Err(code) => {
                return ControlOutcome {
                    notification: ControlNotification::Error(code),
                    should_reboot: false,
                };
            }
        };

        match cmd {
            ControlCommand::Start { image_size, sha256 } => {
                self.handle_start(image_size, sha256, now, state_ch).await
            }
            ControlCommand::WindowEnd { offset, len, crc32 } => {
                self.handle_window_end(offset, len, crc32, now, state_ch)
                    .await
            }
            ControlCommand::Commit => self.handle_commit(state_ch).await,
            ControlCommand::Abort => {
                self.abort_internal(state_ch, true);
                ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::Aborted),
                    should_reboot: false,
                }
            }
        }
    }

    /// Handle a `Write Without Response` chunk on the **Data** characteristic.
    ///
    /// Buffers incoming packets into the 4 KB RAM window without writing to Flash until the
    /// central sends `WINDOW_END [offset, len, crc32]`. If extra bytes arrive past the window
    /// capacity, marks the window overflowed so `WINDOW_END` responds with `WINDOW_NAK` for clean
    /// single-window retry instead of aborting the whole transfer.
    pub async fn handle_data_write<const N: usize>(
        &mut self,
        chunk: &[u8],
        now: Instant,
        _state_ch: &OtaStateChannel<N>,
    ) -> Option<ControlNotification> {
        let Session::Receiving {
            image_size,
            bytes_written,
            ref mut window_len,
            ref mut window_overflowed,
            ref mut last_activity,
            ..
        } = self.session
        else {
            return Some(ControlNotification::Error(OtaErrorCode::InvalidState));
        };

        if chunk.is_empty() {
            return None;
        }

        *last_activity = now;

        if *window_overflowed {
            return None;
        }

        let remaining_total = image_size.saturating_sub(bytes_written) as usize;
        let max_win = remaining_total.min(WINDOW_SIZE);
        match window_len.checked_add(chunk.len()) {
            Some(new_len) if new_len <= max_win => {
                self.window.bytes[*window_len..new_len].copy_from_slice(chunk);
                *window_len = new_len;
            }
            _ => {
                *window_overflowed = true;
            }
        }

        None
    }

    /// Check whether an active OTA transfer has exceeded its inactivity timeout.
    ///
    /// Preserves the resume checkpoint of already-committed 4 KB sectors, returns to `Idle`, and
    /// emits `Some(ControlNotification::Error(OtaErrorCode::Timeout))`.
    pub fn check_timeout<const N: usize>(
        &mut self,
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> Option<ControlNotification> {
        if let Session::Receiving { last_activity, .. } = self.session {
            if now.saturating_duration_since(last_activity) >= self.config.transfer_timeout {
                self.pause_with_checkpoint(state_ch);
                return Some(ControlNotification::Error(OtaErrorCode::Timeout));
            }
        }
        None
    }

    /// Clean up any in-progress transfer if the BLE central disconnects unexpectedly.
    ///
    /// Leaves `otadata` untouched, preserves the resume checkpoint for already-flushed 4 KB
    /// sectors so a reconnecting central can resume seamlessly, and returns state to `Idle`
    /// (unless a reboot is already pending).
    pub fn on_disconnect<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>) {
        if matches!(self.session, Session::Receiving { .. }) {
            self.pause_with_checkpoint(state_ch);
        }
    }

    async fn handle_start<const N: usize>(
        &mut self,
        image_size: u32,
        sha256: [u8; 32],
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> ControlOutcome {
        if !matches!(self.session, Session::Idle) {
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::InvalidState),
                should_reboot: false,
            };
        }

        if image_size == 0 {
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::InvalidImageSize),
                should_reboot: false,
            };
        }

        let target_slot = match self.backend.target_slot() {
            Ok(slot) => slot,
            Err(_) => {
                return ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::FlashError),
                    should_reboot: false,
                };
            }
        };
        let capacity = self.backend.slot_capacity(target_slot);

        if image_size > capacity {
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::ImageTooLarge),
                should_reboot: false,
            };
        }

        // Check whether we can resume an interrupted transfer for the exact same firmware image.
        let resume_offset = match self.checkpoint {
            Some(cp)
                if !self.config.erase_full_slot
                    && cp.target_slot == target_slot
                    && cp.image_size == image_size
                    && constant_time_eq(&cp.expected_sha256, &sha256)
                    && cp.bytes_written <= image_size
                    && (cp.bytes_written % FLASH_SECTOR_SIZE_U32 == 0
                        || cp.bytes_written == image_size) =>
            {
                cp.bytes_written
            }
            _ => {
                self.checkpoint = None;
                0
            }
        };

        let mut pre_erased = false;
        if self.config.erase_full_slot && resume_offset == 0 {
            state_ch.set(OtaState::ErasingTarget);
            if self.backend.erase_slot(target_slot, capacity).await.is_err() {
                state_ch.set(OtaState::Idle);
                return ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::FlashError),
                    should_reboot: false,
                };
            }
            pre_erased = true;
        }

        self.session = Session::Receiving {
            target_slot,
            image_size,
            expected_sha256: sha256,
            bytes_written: resume_offset,
            window_len: 0,
            window_overflowed: false,
            pre_erased,
            last_activity: now,
        };
        state_ch.set(OtaState::Transferring);

        ControlOutcome {
            notification: ControlNotification::Ready { resume_offset },
            should_reboot: false,
        }
    }

    async fn handle_window_end<const N: usize>(
        &mut self,
        offset: u32,
        len: u16,
        crc32: u32,
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> ControlOutcome {
        let (target_slot, image_size, bytes_written, window_len, window_overflowed, pre_erased) =
            match self.session {
                Session::Receiving {
                    target_slot,
                    image_size,
                    bytes_written,
                    window_len,
                    window_overflowed,
                    pre_erased,
                    ..
                } => (
                    target_slot,
                    image_size,
                    bytes_written,
                    window_len,
                    window_overflowed,
                    pre_erased,
                ),
                _ => {
                    return ControlOutcome {
                        notification: ControlNotification::Error(OtaErrorCode::InvalidState),
                        should_reboot: false,
                    };
                }
            };

        let expected_len = (image_size.saturating_sub(bytes_written) as usize).min(WINDOW_SIZE);
        let len_usize = len as usize;

        // Check offset, expected length, received length, overflow flag, and CRC-32.
        let valid = !window_overflowed
            && offset == bytes_written
            && len_usize > 0
            && len_usize == expected_len
            && window_len == len_usize
            && crc32_ieee(&self.window.bytes[..window_len]) == crc32;

        if !valid {
            // Reset ONLY the RAM window buffer and ask the central to re-send this 4 KB window.
            if let Session::Receiving {
                window_len: ref mut wl,
                window_overflowed: ref mut ov,
                last_activity: ref mut ts,
                ..
            } = self.session
            {
                *wl = 0;
                *ov = false;
                *ts = now;
            }
            return ControlOutcome {
                notification: ControlNotification::WindowNak {
                    expected_offset: bytes_written,
                },
                should_reboot: false,
            };
        }

        // Pad any final non-word-aligned tail with 0xFF so Flash ROM writes stay 4-byte aligned.
        let aligned_len = align_up_word(window_len);
        for b in &mut self.window.bytes[window_len..aligned_len] {
            *b = 0xFF;
        }

        // Erase just this single 4 KB sector lazily (unless pre-erased on START).
        if !pre_erased
            && self
                .backend
                .erase_sector(target_slot, bytes_written)
                .await
                .is_err()
        {
            self.abort_internal(state_ch, true);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::FlashError),
                should_reboot: false,
            };
        }

        if self
            .backend
            .write_slot(target_slot, bytes_written, &self.window.bytes[..aligned_len])
            .await
            .is_err()
        {
            self.abort_internal(state_ch, true);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::FlashError),
                should_reboot: false,
            };
        }

        let new_bytes_written = bytes_written + window_len as u32;
        if let Session::Receiving {
            bytes_written: ref mut bw,
            window_len: ref mut wl,
            window_overflowed: ref mut ov,
            last_activity: ref mut ts,
            ..
        } = self.session
        {
            *bw = new_bytes_written;
            *wl = 0;
            *ov = false;
            *ts = now;
        }

        ControlOutcome {
            notification: ControlNotification::ChunkAck {
                bytes_written: new_bytes_written,
            },
            should_reboot: false,
        }
    }

    async fn handle_commit<const N: usize>(
        &mut self,
        state_ch: &OtaStateChannel<N>,
    ) -> ControlOutcome {
        let (target_slot, image_size, expected_sha256, bytes_written, window_len) =
            match self.session {
                Session::Receiving {
                    target_slot,
                    image_size,
                    expected_sha256,
                    bytes_written,
                    window_len,
                    ..
                } => (
                    target_slot,
                    image_size,
                    expected_sha256,
                    bytes_written,
                    window_len,
                ),
                _ => {
                    return ControlOutcome {
                        notification: ControlNotification::Error(OtaErrorCode::InvalidState),
                        should_reboot: false,
                    };
                }
            };

        if window_len != 0 || bytes_written != image_size {
            self.abort_internal(state_ch, false);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::IncompleteImage),
                should_reboot: false,
            };
        }

        // 1. Read back the entire written firmware image from Flash and verify SHA-256.
        let mut hasher = Sha256::new();
        let mut offset: u32 = 0;
        while offset < image_size {
            let remaining = (image_size - offset) as usize;
            let to_read = remaining.min(FLASH_SECTOR_SIZE);
            let aligned_read = align_up_word(to_read);

            if self
                .backend
                .read_slot(target_slot, offset, &mut self.window.bytes[..aligned_read])
                .await
                .is_err()
            {
                self.abort_internal(state_ch, true);
                return ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::FlashError),
                    should_reboot: false,
                };
            }

            hasher.update(&self.window.bytes[..to_read]);
            offset += to_read as u32;
            embassy_futures::yield_now().await;
        }

        let computed: [u8; 32] = hasher.finalize().into();
        if !constant_time_eq(&computed, &expected_sha256) {
            self.abort_internal(state_ch, true);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::HashMismatch),
                should_reboot: false,
            };
        }

        // 2. Validate ESP-IDF image header, chip_id, segments, XOR checksum, and appended hash
        //    before touching otadata.
        if self.config.validate_esp_image {
            if let Err(code) = self
                .validate_written_esp_image(target_slot, image_size)
                .await
            {
                self.abort_internal(state_ch, true);
                return ControlOutcome {
                    notification: ControlNotification::Error(code),
                    should_reboot: false,
                };
            }
        }

        // 3. Atomically activate the target slot with OtaImageState::New.
        if self.backend.activate_slot(target_slot).await.is_err() {
            self.abort_internal(state_ch, true);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::SlotSwitchError),
                should_reboot: false,
            };
        }

        self.checkpoint = None;
        self.session = Session::RebootPending;
        state_ch.set(OtaState::Rebooting);

        ControlOutcome {
            notification: ControlNotification::CommitOk,
            should_reboot: true,
        }
    }

    /// Streaming ESP-IDF image validator reusing `self.window.bytes` (zero extra stack allocation).
    async fn validate_written_esp_image(
        &mut self,
        slot: OtaSlot,
        image_size: u32,
    ) -> Result<(), OtaErrorCode> {
        if image_size < ESP_IMAGE_HEADER_LEN as u32 {
            return Err(OtaErrorCode::InvalidImage);
        }

        self.backend
            .read_slot(slot, 0, &mut self.window.bytes[..ESP_IMAGE_HEADER_LEN])
            .await
            .map_err(|_| OtaErrorCode::FlashError)?;

        let magic = self.window.bytes[0];
        let segment_count = self.window.bytes[1];
        let chip_id = u16::from_le_bytes([self.window.bytes[12], self.window.bytes[13]]);
        let hash_appended = self.window.bytes[23] != 0;

        if magic != ESP_IMAGE_HEADER_MAGIC
            || segment_count == 0
            || (segment_count as usize) > ESP_IMAGE_MAX_SEGMENTS
        {
            return Err(OtaErrorCode::InvalidImage);
        }

        if let Some(expected_chip) = self.backend.expected_chip_id() {
            if chip_id != expected_chip {
                return Err(OtaErrorCode::InvalidImage);
            }
        }

        // Walk segments, checking bounds + 4-byte alignment and accumulating the XOR checksum.
        let mut xor_checksum: u8 = ESP_IMAGE_CHECKSUM_MAGIC;
        let mut rel: u32 = ESP_IMAGE_HEADER_LEN as u32;

        for _ in 0..segment_count {
            let seg_end_hdr = rel
                .checked_add(ESP_IMAGE_SEGMENT_HEADER_LEN as u32)
                .ok_or(OtaErrorCode::InvalidImage)?;
            if seg_end_hdr > image_size {
                return Err(OtaErrorCode::InvalidImage);
            }

            self.backend
                .read_slot(
                    slot,
                    rel,
                    &mut self.window.bytes[..ESP_IMAGE_SEGMENT_HEADER_LEN],
                )
                .await
                .map_err(|_| OtaErrorCode::FlashError)?;
            let data_len = u32::from_le_bytes([
                self.window.bytes[4],
                self.window.bytes[5],
                self.window.bytes[6],
                self.window.bytes[7],
            ]);
            if data_len % 4 != 0 {
                return Err(OtaErrorCode::InvalidImage);
            }

            rel = seg_end_hdr;
            let seg_end = rel
                .checked_add(data_len)
                .ok_or(OtaErrorCode::InvalidImage)?;
            if seg_end > image_size {
                return Err(OtaErrorCode::InvalidImage);
            }

            let mut seg_rem = data_len;
            while seg_rem > 0 {
                let to_read = (seg_rem as usize).min(FLASH_SECTOR_SIZE);
                self.backend
                    .read_slot(slot, rel, &mut self.window.bytes[..to_read])
                    .await
                    .map_err(|_| OtaErrorCode::FlashError)?;
                for &b in &self.window.bytes[..to_read] {
                    xor_checksum ^= b;
                }
                rel += to_read as u32;
                seg_rem -= to_read as u32;
                embassy_futures::yield_now().await;
            }
        }

        let padded_len = rel
            .checked_add(16)
            .map(|v| v & !15)
            .ok_or(OtaErrorCode::InvalidImage)?;
        let expected_total_len = if hash_appended {
            padded_len
                .checked_add(ESP_IMAGE_HASH_TRAILER_LEN)
                .ok_or(OtaErrorCode::InvalidImage)?
        } else {
            padded_len
        };

        if expected_total_len != image_size {
            return Err(OtaErrorCode::InvalidImage);
        }

        // Verify XOR checksum byte at `padded_len - 1`.
        let checksum_word_off = (padded_len - 1) & !3;
        let checksum_byte_idx = ((padded_len - 1) & 3) as usize;
        self.backend
            .read_slot(slot, checksum_word_off, &mut self.window.bytes[..4])
            .await
            .map_err(|_| OtaErrorCode::FlashError)?;
        if self.window.bytes[checksum_byte_idx] != xor_checksum {
            return Err(OtaErrorCode::InvalidImage);
        }

        // If `hash_appended != 0`, verify the 32-byte appended SHA-256 body hash trailer.
        if hash_appended {
            let mut body_hasher = Sha256::new();
            let mut off: u32 = 0;
            while off < padded_len {
                let to_read = ((padded_len - off) as usize).min(FLASH_SECTOR_SIZE);
                let aligned_read = align_up_word(to_read);
                self.backend
                    .read_slot(slot, off, &mut self.window.bytes[..aligned_read])
                    .await
                    .map_err(|_| OtaErrorCode::FlashError)?;
                body_hasher.update(&self.window.bytes[..to_read]);
                off += to_read as u32;
                embassy_futures::yield_now().await;
            }
            let computed_body: [u8; 32] = body_hasher.finalize().into();

            self.backend
                .read_slot(
                    slot,
                    padded_len,
                    &mut self.window.bytes[..ESP_IMAGE_HASH_TRAILER_LEN as usize],
                )
                .await
                .map_err(|_| OtaErrorCode::FlashError)?;
            let mut trailer = [0u8; 32];
            trailer.copy_from_slice(&self.window.bytes[..32]);
            if !constant_time_eq(&computed_body, &trailer) {
                return Err(OtaErrorCode::InvalidImage);
            }
        }

        Ok(())
    }

    fn pause_with_checkpoint<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>) {
        if let Session::Receiving {
            target_slot,
            image_size,
            expected_sha256,
            bytes_written,
            ..
        } = self.session
        {
            if bytes_written > 0 {
                self.checkpoint = Some(ResumeCheckpoint {
                    target_slot,
                    image_size,
                    expected_sha256,
                    bytes_written,
                });
            }
        }
        self.session = Session::Idle;
        state_ch.set(OtaState::Idle);
    }

    fn abort_internal<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>, clear_checkpoint: bool) {
        if clear_checkpoint {
            self.checkpoint = None;
        }
        self.session = Session::Idle;
        state_ch.set(OtaState::Idle);
    }
}

/// Constant-time 32-byte digest comparison.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
