//! Physical `BOOT` button pairing state machine and host-level peer authorization.
//!
//! Enforces the physical security model defined in the specification:
//!
//! - **`Locked` (default):** All unbonded peers are rejected; previously bonded peers stored in
//!   `bond_store` connect and authenticate automatically.
//! - **`PairingOpen` (long press `>= 3 s` after startup):** Opens a configurable 30–60 s
//!   pairing window (default 45 s) allowing a new central to pair and append its credentials to
//!   `bond_store`. Closes automatically on new bond completion or window expiration.
//! - **Bond Reset (very long press `>= 10 s`):** Signals a full `bond_store` wipe and returns to
//!   `Locked`.

use core::cell::RefCell;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use embedded_hal::digital::InputPin;
use embedded_hal_async::digital::Wait;

use crate::state::{OtaState, OtaStateChannel};

/// Timing parameters for the physical `BOOT` button pairing state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingConfig {
    /// Guard delay after startup before monitoring the `BOOT` strapping pin.
    pub startup_guard: Duration,
    /// Debounce settle period for button edge detection.
    pub debounce: Duration,
    /// Minimum continuous hold duration to open the pairing window (spec: `>= 3 s`).
    pub pairing_press: Duration,
    /// Minimum continuous hold duration to trigger a full bond reset (spec: `>= 10 s`).
    pub reset_press: Duration,
    /// Duration the `PairingOpen` window remains open (spec: `30..=60 s`, default `45 s`).
    pub pairing_window: Duration,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            startup_guard: Duration::from_millis(500),
            debounce: Duration::from_millis(50),
            pairing_press: Duration::from_secs(3),
            reset_press: Duration::from_secs(10),
            pairing_window: Duration::from_secs(45),
        }
    }
}

/// Active pairing mode of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMode {
    /// Only already-bonded peers are permitted; unbonded peers are rejected.
    Locked,
    /// A new unbonded peer is temporarily allowed to pair and bond until `deadline`.
    PairingOpen {
        /// Monotonic timestamp when the pairing window automatically expires.
        deadline: Instant,
    },
}

/// Decision returned by [`PairingController::authorize_peer`] at the host/GATT layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthorization {
    /// Peer is already present in `bond_store`; allow encrypted reconnection without pairing.
    AllowedBonded,
    /// Device is in `PairingOpen`; allow this unbonded peer to pair and append a bond.
    AllowedForPairing,
    /// Device is `Locked` and peer is unbonded; reject/disconnect immediately.
    Rejected,
}

/// Discrete event emitted by the physical button state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingAction {
    /// `BOOT` was held `>= 3 s` (and `< 10 s`); pairing window is now open.
    OpenedPairing,
    /// Pairing window closed due to timeout or bond completion.
    ClosedPairing,
    /// `BOOT` was held `>= 10 s`; caller must erase `bond_store` and clear stack bonds.
    BondResetRequested,
}

#[derive(Debug, Clone, Copy)]
struct InnerState {
    mode: PairingMode,
}

/// Thread-safe (`Sync`) controller managing `Locked` / `PairingOpen` state and bond-reset signals.
pub struct PairingController {
    config: PairingConfig,
    state: Mutex<CriticalSectionRawMutex, RefCell<InnerState>>,
    reset_signal: Signal<CriticalSectionRawMutex, ()>,
    window_changed: Signal<CriticalSectionRawMutex, ()>,
}

impl PairingController {
    /// Create a new `PairingController` starting in [`PairingMode::Locked`].
    pub const fn new(config: PairingConfig) -> Self {
        Self {
            config,
            state: Mutex::new(RefCell::new(InnerState {
                mode: PairingMode::Locked,
            })),
            reset_signal: Signal::new(),
            window_changed: Signal::new(),
        }
    }

    /// Returns the active [`PairingConfig`].
    pub const fn config(&self) -> PairingConfig {
        self.config
    }

    /// Inspect the current [`PairingMode`], automatically transitioning expired windows to `Locked`.
    pub fn mode(&self, now: Instant) -> PairingMode {
        self.state.lock(|cell| {
            let mut inner = cell.borrow_mut();
            if let PairingMode::PairingOpen { deadline } = inner.mode {
                if now >= deadline {
                    inner.mode = PairingMode::Locked;
                }
            }
            inner.mode
        })
    }

    /// Returns `true` if the pairing window is currently open at timestamp `now`.
    pub fn is_pairing_open(&self, now: Instant) -> bool {
        matches!(self.mode(now), PairingMode::PairingOpen { .. })
    }

    /// Open the pairing window for [`PairingConfig::pairing_window`] starting at `now`.
    pub fn open_pairing(&self, now: Instant) {
        let deadline = now + self.config.pairing_window;
        self.state.lock(|cell| {
            cell.borrow_mut().mode = PairingMode::PairingOpen { deadline };
        });
        self.window_changed.signal(());
    }

    /// Close the pairing window immediately and return to [`PairingMode::Locked`].
    ///
    /// Returns `true` if the mode transitioned from `PairingOpen` to `Locked`.
    pub fn close_pairing(&self) -> bool {
        let was_open = self.state.lock(|cell| {
            let mut inner = cell.borrow_mut();
            let open = matches!(inner.mode, PairingMode::PairingOpen { .. });
            inner.mode = PairingMode::Locked;
            open
        });
        if was_open {
            self.window_changed.signal(());
        }
        was_open
    }

    /// Notify the controller that a new peer bond just completed; closes `PairingOpen` immediately.
    pub fn on_bond_completed(&self) -> bool {
        self.close_pairing()
    }

    /// Host-level authorization decision for an incoming or active BLE peer.
    pub fn authorize_peer(&self, is_bonded: bool, now: Instant) -> PeerAuthorization {
        if is_bonded {
            return PeerAuthorization::AllowedBonded;
        }
        if self.is_pairing_open(now) {
            PeerAuthorization::AllowedForPairing
        } else {
            PeerAuthorization::Rejected
        }
    }

    /// Evaluate a completed button press hold duration deterministically (also used in unit tests).
    pub fn evaluate_press_duration(&self, held: Duration, now: Instant) -> Option<PairingAction> {
        if held >= self.config.reset_press {
            self.close_pairing();
            self.reset_signal.signal(());
            Some(PairingAction::BondResetRequested)
        } else if held >= self.config.pairing_press {
            self.open_pairing(now);
            Some(PairingAction::OpenedPairing)
        } else {
            None
        }
    }

    /// Returns `true` (consuming the pending flag) if a `>= 10 s` bond reset was requested.
    pub fn take_bond_reset_request(&self) -> bool {
        self.reset_signal.try_take().is_some()
    }

    /// Async future that resolves when a `>= 10 s` bond reset is requested.
    pub async fn wait_bond_reset(&self) {
        self.reset_signal.wait().await;
    }

    /// Expire an open pairing window back to `Locked` once its deadline elapses, updating `state_ch`
    /// if the OTA engine is not busy transferring.
    pub async fn run_window_expiration<const N: usize>(&self, state_ch: &OtaStateChannel<N>) -> ! {
        loop {
            let now = Instant::now();
            match self.mode(now) {
                PairingMode::PairingOpen { deadline } => {
                    if state_ch.get() == OtaState::Idle {
                        state_ch.set(OtaState::PairingOpen);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    match select(Timer::after(remaining), self.window_changed.wait()).await {
                        Either::First(()) => {
                            self.close_pairing();
                            if state_ch.get() == OtaState::PairingOpen {
                                state_ch.set(OtaState::Idle);
                            }
                        }
                        Either::Second(()) => {
                            if !self.is_pairing_open(Instant::now())
                                && state_ch.get() == OtaState::PairingOpen
                            {
                                state_ch.set(OtaState::Idle);
                            }
                        }
                    }
                }
                PairingMode::Locked => {
                    if state_ch.get() == OtaState::PairingOpen {
                        state_ch.set(OtaState::Idle);
                    }
                    self.window_changed.wait().await;
                }
            }
        }
    }
}

/// Async task monitoring an active-low `BOOT` button pin (internal pull-up).
///
/// - Waits [`PairingConfig::startup_guard`] before monitoring so boot-mode strapping is unaffected.
/// - Holding the button for `>= 3 s` and releasing before `10 s` opens `PairingOpen`.
/// - Holding continuously until `10 s` triggers an immediate bond reset (returning to `Locked`).
pub async fn monitor_boot_button<P, const N: usize>(
    mut button: P,
    controller: &PairingController,
    state_ch: &OtaStateChannel<N>,
) -> !
where
    P: InputPin + Wait,
{
    let cfg = controller.config();
    Timer::after(cfg.startup_guard).await;

    // If the user was still holding BOOT from reset, wait until released before monitoring.
    if button.is_low().unwrap_or(false) {
        let _ = button.wait_for_high().await;
        Timer::after(cfg.debounce).await;
    }

    loop {
        // Wait for active-low press.
        let _ = button.wait_for_low().await;
        Timer::after(cfg.debounce).await;
        if !button.is_low().unwrap_or(false) {
            continue;
        }

        let pressed_at = Instant::now();
        let remaining_to_pairing = cfg
            .pairing_press
            .checked_sub(cfg.debounce)
            .unwrap_or(Duration::from_ticks(0));

        // Phase 1: Wait until either release or 3 s pairing threshold.
        match select(button.wait_for_high(), Timer::after(remaining_to_pairing)).await {
            Either::First(_) => {
                // Short press (< 3 s): ignored.
                Timer::after(cfg.debounce).await;
                continue;
            }
            Either::Second(()) => {
                // Reached 3 s threshold; wait for either release (open pairing) or 10 s (bond reset).
                let elapsed = Instant::now().saturating_duration_since(pressed_at);
                let remaining_to_reset = cfg
                    .reset_press
                    .checked_sub(elapsed)
                    .unwrap_or(Duration::from_ticks(0));
                match select(button.wait_for_high(), Timer::after(remaining_to_reset)).await {
                    Either::First(_) => {
                        controller.open_pairing(Instant::now());
                        if state_ch.get() == OtaState::Idle {
                            state_ch.set(OtaState::PairingOpen);
                        }
                        Timer::after(cfg.debounce).await;
                    }
                    Either::Second(()) => {
                        // Reached 10 s threshold: trigger bond reset immediately and lock.
                        controller.close_pairing();
                        controller.reset_signal.signal(());
                        if state_ch.get() == OtaState::PairingOpen {
                            state_ch.set(OtaState::Idle);
                        }
                        let _ = button.wait_for_high().await;
                        Timer::after(cfg.debounce).await;
                    }
                }
            }
        }
    }
}
