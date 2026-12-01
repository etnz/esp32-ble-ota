//! Synchronized 4 KB windowed OTA transfer engine, SHA-256 verification, and A/B switching.
//!
//! This module is completely independent of ESP32 hardware registers through the
//! [`OtaFlashBackend`] trait, enabling full end-to-end host unit and integration testing.

use embassy_time::{Duration, Instant};
use sha2::{Digest, Sha256};

use crate::partitions::{FLASH_SECTOR_SIZE, OtaSlot, align_up_sector, align_up_word};
use crate::protocol::{
    ControlCommand, ControlNotification, DEFAULT_TRANSFER_TIMEOUT_SECS, DeviceInfo, OtaErrorCode,
    WINDOW_SIZE,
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

    /// Returns the maximum capacity in bytes of the specified OTA slot.
    fn slot_capacity(&self, slot: OtaSlot) -> u32;

    /// Erase `size` bytes (rounded up to 4 KB sectors) at the start of `slot`.
    ///
    /// Implementations should yield between sector erasures (`embassy_futures::yield_now().await`)
    /// so BLE connection supervision timers are never starved.
    async fn erase_slot(&mut self, slot: OtaSlot, size: u32) -> Result<(), Self::Error>;

    /// Write `data` (length is word-aligned) at `offset` bytes from the start of `slot`.
    async fn write_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        data: &[u8],
    ) -> Result<(), Self::Error>;

    /// Read `buf.len()` bytes at `offset` bytes from the start of `slot` (used for SHA-256 readback).
    async fn read_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), Self::Error>;

    /// Atomically update `otadata` so `slot` is booted after the next reset.
    async fn activate_slot(&mut self, slot: OtaSlot) -> Result<(), Self::Error>;
}

/// Configuration options for [`OtaEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaEngineConfig {
    /// Inactivity timeout during an active transfer before aborting back to `Idle`.
    pub transfer_timeout: Duration,
    /// When `true`, `START` erases the entire inactive slot; when `false` (default), erases all
    /// 4 KB sectors covering `image_size` (significantly faster while keeping every target sector
    /// freshly erased).
    pub erase_full_slot: bool,
}

impl Default for OtaEngineConfig {
    fn default() -> Self {
        Self {
            transfer_timeout: Duration::from_secs(DEFAULT_TRANSFER_TIMEOUT_SECS),
            erase_full_slot: false,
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

#[derive(Debug, Clone, Copy)]
enum Session {
    Idle,
    Receiving {
        target_slot: OtaSlot,
        image_size: u32,
        expected_sha256: [u8; 32],
        bytes_written: u32,
        window_len: usize,
        last_activity: Instant,
    },
    RebootPending,
}

/// Stateful, synchronized 4 KB windowed OTA update engine.
pub struct OtaEngine<B> {
    backend: B,
    config: OtaEngineConfig,
    session: Session,
    window: AlignedWindowBuf,
}

impl<B: OtaFlashBackend> OtaEngine<B> {
    /// Create a new `OtaEngine` in the `Idle` state.
    pub const fn new(backend: B, config: OtaEngineConfig) -> Self {
        Self {
            backend,
            config,
            session: Session::Idle,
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
        let target_capacity = self.backend.slot_capacity(active.inactive());
        Ok(DeviceInfo::new(active, target_capacity))
    }

    /// Handle a write to the **Control Point** characteristic (`START`, `COMMIT`, `ABORT`).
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
            ControlCommand::Commit => self.handle_commit(state_ch).await,
            ControlCommand::Abort => {
                self.abort_internal(state_ch);
                ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::Aborted),
                    should_reboot: false,
                }
            }
        }
    }

    /// Handle a `Write Without Response` chunk on the **Data** characteristic.
    ///
    /// Returns `Some(ControlNotification::ChunkAck { .. })` when a 4 KB window (or the final
    /// partial window) has been flushed to Flash, `Some(ControlNotification::Error(..))` on
    /// protocol or Flash failure, or `None` while buffering packets within the active window.
    pub async fn handle_data_write<const N: usize>(
        &mut self,
        chunk: &[u8],
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> Option<ControlNotification> {
        let (target_slot, image_size, bytes_written, window_len) = match self.session {
            Session::Receiving {
                target_slot,
                image_size,
                bytes_written,
                window_len,
                ..
            } => (target_slot, image_size, bytes_written, window_len),
            _ => return Some(ControlNotification::Error(OtaErrorCode::InvalidState)),
        };

        if chunk.is_empty() {
            return None;
        }

        let new_window_len = match window_len.checked_add(chunk.len()) {
            Some(v) => v,
            None => {
                self.abort_internal(state_ch);
                return Some(ControlNotification::Error(OtaErrorCode::WindowOverflow));
            }
        };

        let remaining_total = image_size.saturating_sub(bytes_written) as usize;
        if new_window_len > WINDOW_SIZE || new_window_len > remaining_total {
            self.abort_internal(state_ch);
            return Some(ControlNotification::Error(OtaErrorCode::WindowOverflow));
        }

        self.window.bytes[window_len..new_window_len].copy_from_slice(chunk);

        if let Session::Receiving {
            window_len: ref mut wl,
            last_activity: ref mut ts,
            ..
        } = self.session
        {
            *wl = new_window_len;
            *ts = now;
        }

        let is_full_window = new_window_len == WINDOW_SIZE;
        let is_final_window = new_window_len == remaining_total;
        if !(is_full_window || is_final_window) {
            return None;
        }

        // Pad any final non-word-aligned tail with 0xFF so Flash ROM writes stay 4-byte aligned.
        let aligned_len = align_up_word(new_window_len);
        for b in &mut self.window.bytes[new_window_len..aligned_len] {
            *b = 0xFF;
        }

        if self
            .backend
            .write_slot(target_slot, bytes_written, &self.window.bytes[..aligned_len])
            .await
            .is_err()
        {
            self.abort_internal(state_ch);
            return Some(ControlNotification::Error(OtaErrorCode::FlashError));
        }

        let new_bytes_written = bytes_written + new_window_len as u32;
        if let Session::Receiving {
            bytes_written: ref mut bw,
            window_len: ref mut wl,
            last_activity: ref mut ts,
            ..
        } = self.session
        {
            *bw = new_bytes_written;
            *wl = 0;
            *ts = now;
        }

        Some(ControlNotification::ChunkAck {
            bytes_written: new_bytes_written,
        })
    }

    /// Check whether an active OTA transfer has exceeded its inactivity timeout.
    ///
    /// If timed out, leaves `otadata` untouched, resets to `Idle`, and returns
    /// `Some(ControlNotification::Error(OtaErrorCode::Timeout))`.
    pub fn check_timeout<const N: usize>(
        &mut self,
        now: Instant,
        state_ch: &OtaStateChannel<N>,
    ) -> Option<ControlNotification> {
        if let Session::Receiving { last_activity, .. } = self.session {
            if now.saturating_duration_since(last_activity) >= self.config.transfer_timeout {
                self.abort_internal(state_ch);
                return Some(ControlNotification::Error(OtaErrorCode::Timeout));
            }
        }
        None
    }

    /// Clean up any in-progress transfer if the BLE central disconnects unexpectedly.
    ///
    /// Leaves `otadata` untouched and returns state to `Idle` (unless a reboot is already pending).
    pub fn on_disconnect<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>) {
        if matches!(self.session, Session::Receiving { .. }) {
            self.abort_internal(state_ch);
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

        let active_slot = match self.backend.active_slot() {
            Ok(slot) => slot,
            Err(_) => {
                return ControlOutcome {
                    notification: ControlNotification::Error(OtaErrorCode::FlashError),
                    should_reboot: false,
                };
            }
        };
        let target_slot = active_slot.inactive();
        let capacity = self.backend.slot_capacity(target_slot);

        if image_size > capacity {
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::ImageTooLarge),
                should_reboot: false,
            };
        }

        state_ch.set(OtaState::ErasingTarget);
        let erase_len = if self.config.erase_full_slot {
            capacity
        } else {
            align_up_sector(image_size).min(capacity)
        };

        if self.backend.erase_slot(target_slot, erase_len).await.is_err() {
            state_ch.set(OtaState::Idle);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::FlashError),
                should_reboot: false,
            };
        }

        self.session = Session::Receiving {
            target_slot,
            image_size,
            expected_sha256: sha256,
            bytes_written: 0,
            window_len: 0,
            last_activity: now,
        };
        state_ch.set(OtaState::Transferring);

        ControlOutcome {
            notification: ControlNotification::Ready,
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
            self.abort_internal(state_ch);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::IncompleteImage),
                should_reboot: false,
            };
        }

        // Read back the entire written firmware image from Flash and compute SHA-256.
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
                self.abort_internal(state_ch);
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
            self.abort_internal(state_ch);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::HashMismatch),
                should_reboot: false,
            };
        }

        if self.backend.activate_slot(target_slot).await.is_err() {
            self.abort_internal(state_ch);
            return ControlOutcome {
                notification: ControlNotification::Error(OtaErrorCode::SlotSwitchError),
                should_reboot: false,
            };
        }

        self.session = Session::RebootPending;
        state_ch.set(OtaState::Rebooting);

        ControlOutcome {
            notification: ControlNotification::CommitOk,
            should_reboot: true,
        }
    }

    fn abort_internal<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>) {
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
