//! Non-blocking OTA lifecycle state visibility for host applications.
//!
//! Host firmwares (and `ble-ota-bootstrap`) subscribe to [`OtaStateChannel`] to react
//! asynchronously to state transitions — for example, driving status LED patterns or
//! pausing real-time PWM animations while SPI Flash sectors are being erased/written.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::watch::{Receiver, Sender, Watch};

/// Public lifecycle state of the OTA subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaState {
    /// No OTA session or pairing window active; normal operation.
    Idle,
    /// Physical `BOOT` button long-press opened the temporary pairing window.
    PairingOpen,
    /// `START` accepted; erasing inactive OTA Flash partition sectors.
    ErasingTarget,
    /// Receiving and flushing 4 KB firmware windows (or verifying SHA-256 on `COMMIT`).
    Transferring,
    /// `COMMIT` succeeded and `otadata` switched; clean system reboot is imminent.
    Rebooting,
}

impl Default for OtaState {
    fn default() -> Self {
        Self::Idle
    }
}

/// Broadcast channel exposing non-blocking [`OtaState`] transitions to up to `N` subscribers.
///
/// Defaults to `N = 4` concurrent observers (e.g., LED driver, application pause controller,
/// telemetry logger, and pairing monitor).
pub struct OtaStateChannel<const N: usize = 4> {
    watch: Watch<CriticalSectionRawMutex, OtaState, N>,
}

/// Async subscriber handle returned by [`OtaStateChannel::receiver`].
pub type OtaStateReceiver<'a, const N: usize = 4> =
    Receiver<'a, CriticalSectionRawMutex, OtaState, N>;

/// Sender handle returned by [`OtaStateChannel::sender`].
pub type OtaStateSender<'a, const N: usize = 4> =
    Sender<'a, CriticalSectionRawMutex, OtaState, N>;

impl<const N: usize> OtaStateChannel<N> {
    /// Create a new state channel initialized to [`OtaState::Idle`].
    pub const fn new() -> Self {
        Self {
            watch: Watch::new_with(OtaState::Idle),
        }
    }

    /// Publish a new [`OtaState`], waking all waiting subscribers if the state changed.
    pub fn set(&self, state: OtaState) {
        self.watch.sender().send_if_modified(|current| {
            let changed = *current != Some(state);
            *current = Some(state);
            changed
        });
    }

    /// Read the latest published [`OtaState`] without blocking.
    pub fn get(&self) -> OtaState {
        self.watch.try_get().unwrap_or(OtaState::Idle)
    }

    /// Obtain a sender handle.
    pub fn sender(&self) -> OtaStateSender<'_, N> {
        self.watch.sender()
    }

    /// Subscribe to state transitions. Returns `None` if all `N` receiver slots are in use.
    pub fn receiver(&self) -> Option<OtaStateReceiver<'_, N>> {
        self.watch.receiver()
    }
}

impl<const N: usize> Default for OtaStateChannel<N> {
    fn default() -> Self {
        Self::new()
    }
}
