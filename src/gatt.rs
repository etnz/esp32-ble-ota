//! `trouble-host` GATT service definition, event delegation, and bootstrap advertising helpers.
//!
//! Downstream applications embed [`OtaService`] directly inside their own `#[gatt_server]`
//! alongside domain-specific services (e.g., BTHome, sensors, lighting), then delegate
//! incoming GATT and security events to [`OtaGattHandler`].

use embassy_time::Instant;
use embedded_storage::nor_flash::NorFlash;
use trouble_host::prelude::*;

use crate::bond_store::{BondStore, BondStoreError};
use crate::identity::{FirmwareIdentity, MAX_GATT_IDENTITY_LEN};
use crate::ota_engine::{OtaEngine, OtaFlashBackend};
use crate::pairing::{PairingController, PeerAuthorization};
use crate::protocol::{
    BOOTSTRAP_DEVICE_NAME, ControlNotification, DLE_MAX_OCTETS, DLE_MAX_TIME_US,
    MAX_NOTIFICATION_LEN,
};
use crate::state::OtaStateChannel;
use crate::uuids::OTA_SERVICE_UUID_BYTES;

/// Maximum legacy BLE advertising / scan-response payload size (31 bytes).
pub const LEGACY_ADV_MAX_LEN: usize = 31;

/// Encoded legacy connectable BLE advertisement and scan-response buffers for `ble-ota-bootstrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapAdvertisement {
    /// Raw `ADV_IND` payload bytes.
    pub adv_data: [u8; LEGACY_ADV_MAX_LEN],
    /// Valid byte length within `adv_data`.
    pub adv_len: usize,
    /// Raw `SCAN_RSP` payload bytes.
    pub scan_data: [u8; LEGACY_ADV_MAX_LEN],
    /// Valid byte length within `scan_data`.
    pub scan_len: usize,
}

impl BootstrapAdvertisement {
    /// Build the canonical `ble-ota-bootstrap` advertisement (`ADV_IND` + `SCAN_RSP`):
    ///
    /// - `ADV_IND`: Flags (`LE General Discoverable Mode`, `BR/EDR Not Supported`) + Complete List
    ///   of 128-bit Service UUIDs containing [`OTA_SERVICE_UUID_BYTES`].
    /// - `SCAN_RSP`: Complete Local Name `"ESP32-BLE-OTA"`.
    /// - Contains **no** BTHome service data payload.
    pub fn build() -> Result<Self, AdvertisementDataError> {
        let mut adv_data = [0u8; LEGACY_ADV_MAX_LEN];
        let adv_len = AdStructure::encode_slice(
            &[
                AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
                AdStructure::CompleteServiceUuids128(&[OTA_SERVICE_UUID_BYTES]),
            ],
            &mut adv_data,
        )
        .map_err(|_| AdvertisementDataError::TooLong)?;

        let mut scan_data = [0u8; LEGACY_ADV_MAX_LEN];
        let scan_len = AdStructure::encode_slice(
            &[AdStructure::CompleteLocalName(
                BOOTSTRAP_DEVICE_NAME.as_bytes(),
            )],
            &mut scan_data,
        )
        .map_err(|_| AdvertisementDataError::TooLong)?;

        Ok(Self {
            adv_data,
            adv_len,
            scan_data,
            scan_len,
        })
    }

    /// Borrow as a `trouble-host` connectable scannable legacy [`Advertisement`].
    pub fn as_advertisement(&self) -> Advertisement<'_> {
        Advertisement::ConnectableScannableUndirected {
            adv_data: &self.adv_data[..self.adv_len],
            scan_data: &self.scan_data[..self.scan_len],
        }
    }
}

#[allow(missing_docs)]
mod service_def {
    use heapless::Vec;
    use trouble_host::prelude::*;

    use crate::identity::MAX_GATT_IDENTITY_LEN;
    use crate::protocol::DEVICE_INFO_LEN;
    use crate::uuids::{
        OTA_CONTROL_POINT_UUID, OTA_DATA_UUID, OTA_DEVICE_INFO_UUID, OTA_FIRMWARE_IDENTITY_UUID,
        OTA_SERVICE_UUID,
    };

    /// Static `trouble-host` GATT service exposing the OTA Control Point, Data, Device Info, and
    /// Firmware Identity characteristics, all requiring an encrypted/bonded link.
    ///
    /// Embed this struct directly inside a downstream `#[gatt_server]` definition:
    ///
    /// ```rust,ignore
    /// #[gatt_server]
    /// struct MyAppServer {
    ///     ota: esp32_ble_ota::gatt::OtaService,
    ///     // ... downstream application services ...
    /// }
    /// ```
    #[gatt_service(uuid = OTA_SERVICE_UUID)]
    pub struct OtaService {
        /// Session commands (`START`, `COMMIT`, `ABORT`) and flow-control/status notifications
        /// (`READY`, `CHUNK_ACK`, `COMMIT_OK`, `ERROR`).
        #[characteristic(uuid = OTA_CONTROL_POINT_UUID, write, notify, permissions(encrypted))]
        pub control_point: [u8; 8],

        /// High-throughput raw firmware image chunks (`Write Without Response`).
        #[characteristic(uuid = OTA_DATA_UUID, write_without_response, permissions(encrypted))]
        pub data: [u8; 1],

        /// Read-only OTA metadata: `[protocol_version: u8, active_slot: u8, max_slot_size: u32 LE]`.
        #[characteristic(uuid = OTA_DEVICE_INFO_UUID, read, permissions(encrypted))]
        pub device_info: [u8; DEVICE_INFO_LEN],

        /// Read-only running firmware identity: `[sha256: [u8; 32], fw_name_utf8...]`.
        #[characteristic(uuid = OTA_FIRMWARE_IDENTITY_UUID, read, permissions(encrypted))]
        pub firmware_identity: Vec<u8, MAX_GATT_IDENTITY_LEN>,
    }
}

pub use service_def::OtaService;

/// Outcome returned when delegating a [`GattEvent`] to [`OtaGattHandler::handle_gatt_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GattDispatchOutcome {
    /// Event belonged to the OTA service and was completely processed.
    Handled {
        /// `true` if `COMMIT` succeeded and the host must reboot after flushing the link.
        should_reboot: bool,
    },
    /// Event belonged to a non-OTA characteristic; caller should handle it normally.
    NotForOta,
}

/// Outcome returned when evaluating a newly established connection against `bond_store` and
/// [`PairingController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionAuthOutcome {
    /// Peer is authorized (either already bonded or allowed to pair while `PairingOpen`).
    Authorized(PeerAuthorization),
    /// Peer is unbonded while the device is `Locked`; the connection has been disconnected.
    RejectedAndDisconnected,
}

/// Delegates BLE connection security, bond persistence, and OTA GATT events for any
/// `trouble-host` application.
pub struct OtaGattHandler<B> {
    engine: OtaEngine<B>,
    identity: Option<FirmwareIdentity>,
}

impl<B: OtaFlashBackend> OtaGattHandler<B> {
    /// Wrap an [`OtaEngine`] in a GATT event handler without a cached [`FirmwareIdentity`].
    pub const fn new(engine: OtaEngine<B>) -> Self {
        Self {
            engine,
            identity: None,
        }
    }

    /// Wrap an [`OtaEngine`] together with the running [`FirmwareIdentity`] exposed over the
    /// `OTA_FIRMWARE_IDENTITY_UUID` GATT characteristic.
    pub const fn with_identity(engine: OtaEngine<B>, identity: FirmwareIdentity) -> Self {
        Self {
            engine,
            identity: Some(identity),
        }
    }

    /// Set or update the [`FirmwareIdentity`] served on the `OTA_FIRMWARE_IDENTITY_UUID` characteristic.
    pub fn set_identity(&mut self, identity: FirmwareIdentity) {
        self.identity = Some(identity);
    }

    /// Inspect the configured [`FirmwareIdentity`], if any.
    pub fn identity(&self) -> Option<&FirmwareIdentity> {
        self.identity.as_ref()
    }

    /// Borrow the underlying [`OtaEngine`].
    pub fn engine(&self) -> &OtaEngine<B> {
        &self.engine
    }

    /// Mutably borrow the underlying [`OtaEngine`].
    pub fn engine_mut(&mut self) -> &mut OtaEngine<B> {
        &mut self.engine
    }

    /// Enforce host-level bond policy on a newly accepted connection and configure bondability
    /// and BLE 4.2+ Data Length Extension (DLE).
    ///
    /// - If the peer is already present in `bond_store`, allows encrypted reconnection.
    /// - If the peer is unbonded and [`PairingController`] is in `PairingOpen`, enables bonding
    ///   on the connection so the central can pair and append its credentials.
    /// - If the peer is unbonded and [`PairingController`] is `Locked`, disconnects immediately.
    pub async fn on_connect<C, P>(
        &mut self,
        conn: &GattConnection<'_, '_, P>,
        _stack: &Stack<'_, C, P>,
        bond_store: &BondStore,
        pairing: &PairingController,
        now: Instant,
    ) -> ConnectionAuthOutcome
    where
        C: Controller,
        P: PacketPool,
    {
        let raw = conn.raw();
        let peer_addr = raw.peer_address();
        let is_bonded = raw.is_bonded_peer() || bond_store.contains_address(&peer_addr);
        let pairing_open = pairing.is_pairing_open(now);

        match pairing.authorize_peer(is_bonded, now) {
            PeerAuthorization::AllowedBonded => {
                // If the user explicitly opened PairingOpen (e.g., phone deleted its bond and is
                // re-bonding), enable bondable + request security so the peer can re-pair and
                // update its existing record in bond_store.
                // Note: Defer BLE 4.2+ DLE (`request_dle`) until AFTER encryption is established
                // so LL_LENGTH_REQ never races LL_ENC_REQ on ESP32-C3 (which can cause MIC Failure).
                let _ = raw.set_bondable(pairing_open);
                if pairing_open {
                    let _ = raw.request_security();
                }
                ConnectionAuthOutcome::Authorized(if pairing_open {
                    PeerAuthorization::AllowedForPairing
                } else {
                    PeerAuthorization::AllowedBonded
                })
            }
            PeerAuthorization::AllowedForPairing => {
                let _ = raw.set_bondable(true);
                // Proactively send an SMP Security Request so centrals (nRF Connect, Android,
                // iOS, BlueZ) immediately initiate pairing/bonding upon connecting.
                let _ = raw.request_security();
                ConnectionAuthOutcome::Authorized(PeerAuthorization::AllowedForPairing)
            }
            PeerAuthorization::Rejected => {
                raw.disconnect();
                ConnectionAuthOutcome::RejectedAndDisconnected
            }
        }
    }

    /// Negotiate BLE 4.2+ Data Length Extension (`251` octets / `2120 us`) for high-throughput OTA.
    ///
    /// Call this after `GattConnectionEvent::Encrypted` or `GattConnectionEvent::PairingComplete`
    /// so `LL_LENGTH_REQ` does not race link-layer encryption startup.
    pub async fn request_dle<C, P>(
        conn: &GattConnection<'_, '_, P>,
        stack: &Stack<'_, C, P>,
    ) where
        C: Controller
            + bt_hci::controller::ControllerCmdSync<bt_hci::cmd::le::LeSetDataLength>
            + bt_hci::controller::ControllerCmdSync<bt_hci::cmd::le::LeReadLocalSupportedFeatures>,
        P: PacketPool,
    {
        let _ = conn
            .raw()
            .update_data_length(stack, DLE_MAX_OCTETS, DLE_MAX_TIME_US)
            .await;
    }

    /// Persist a newly completed BLE bond into `bond_store` and automatically close `PairingOpen`.
    ///
    /// Returns `Ok(true)` if a new bond was persisted, `Ok(false)` if pairing was non-bonded.
    pub fn on_pairing_complete<F, const N: usize>(
        &mut self,
        bond: Option<BondInformation>,
        flash: &mut F,
        bond_store: &mut BondStore,
        pairing: &PairingController,
        state_ch: &OtaStateChannel<N>,
    ) -> Result<bool, BondStoreError<F::Error>>
    where
        F: NorFlash,
    {
        let Some(bond_info) = bond else {
            return Ok(false);
        };
        if !bond_info.is_bonded {
            return Ok(false);
        }

        bond_store.upsert(flash, bond_info)?;
        pairing.on_bond_completed();
        if state_ch.get() == crate::state::OtaState::PairingOpen {
            state_ch.set(crate::state::OtaState::Idle);
        }
        Ok(true)
    }

    /// Delegate a [`GattEvent`] to the OTA service if its handle matches `service`.
    ///
    /// Non-OTA events are returned untouched via [`GattDispatchOutcome::NotForOta`] — note that
    /// because [`GattEvent`] is moved only when matched, pass `&GattEvent` check or use
    /// [`Self::is_ota_handle`] first if your host app also handles its own characteristics!
    pub fn is_ota_handle(service: &OtaService, handle: u16) -> bool {
        handle == service.control_point.handle
            || handle == service.data.handle
            || handle == service.device_info.handle
            || handle == service.firmware_identity.handle
    }

    /// Process a [`GattEvent`] belonging to [`OtaService`].
    ///
    /// Callers with additional application services should check [`Self::is_ota_handle`] on
    /// `Read`/`Write` events first so non-OTA events can be handled by the host application.
    pub async fn handle_gatt_event<P, const N: usize>(
        &mut self,
        service: &OtaService,
        conn: &GattConnection<'_, '_, P>,
        event: GattEvent<'_, '_, P>,
        bond_store: &BondStore,
        state_ch: &OtaStateChannel<N>,
    ) -> GattDispatchOutcome
    where
        P: PacketPool,
    {
        let raw = conn.raw();
        let is_encrypted_and_bonded = matches!(
            raw.security_level(),
            Ok(SecurityLevel::Encrypted | SecurityLevel::EncryptedAuthenticated)
        ) && (raw.is_bonded_peer() || bond_store.contains_address(&raw.peer_address()));

        match event {
            GattEvent::Read(read_ev) if read_ev.handle() == service.device_info.handle => {
                if !is_encrypted_and_bonded {
                    if let Ok(reply) = read_ev.reject(AttErrorCode::INSUFFICIENT_AUTHENTICATION) {
                        reply.send().await;
                    }
                    return GattDispatchOutcome::Handled {
                        should_reboot: false,
                    };
                }

                match self.engine.device_info() {
                    Ok(info) => {
                        let encoded = info.encode();
                        let _ = conn.set(&service.device_info, &encoded);
                        if let Ok(reply) = read_ev.accept() {
                            reply.send().await;
                        }
                    }
                    Err(_) => {
                        if let Ok(reply) = read_ev.reject(AttErrorCode::UNLIKELY_ERROR) {
                            reply.send().await;
                        }
                    }
                }
                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            GattEvent::Read(read_ev) if read_ev.handle() == service.firmware_identity.handle => {
                if !is_encrypted_and_bonded {
                    if let Ok(reply) = read_ev.reject(AttErrorCode::INSUFFICIENT_AUTHENTICATION) {
                        reply.send().await;
                    }
                    return GattDispatchOutcome::Handled {
                        should_reboot: false,
                    };
                }

                if let Some(ref identity) = self.identity {
                    let mut buf = [0u8; MAX_GATT_IDENTITY_LEN];
                    match identity.encode_gatt_value(&mut buf) {
                        Ok(len) => {
                            let mut val: heapless::Vec<u8, MAX_GATT_IDENTITY_LEN> =
                                heapless::Vec::new();
                            let _ = val.extend_from_slice(&buf[..len]);
                            let _ = conn.set(&service.firmware_identity, &val);
                            if let Ok(reply) = read_ev.accept() {
                                reply.send().await;
                            }
                        }
                        Err(_) => {
                            if let Ok(reply) = read_ev.reject(AttErrorCode::UNLIKELY_ERROR) {
                                reply.send().await;
                            }
                        }
                    }
                } else if let Ok(reply) = read_ev.reject(AttErrorCode::ATTRIBUTE_NOT_FOUND) {
                    reply.send().await;
                }
                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            GattEvent::Write(write_ev) if write_ev.handle() == service.control_point.handle => {
                if !is_encrypted_and_bonded {
                    if let Ok(reply) = write_ev.reject(AttErrorCode::INSUFFICIENT_AUTHENTICATION) {
                        reply.send().await;
                    }
                    return GattDispatchOutcome::Handled {
                        should_reboot: false,
                    };
                }

                // Copy the small control payload (max 37 bytes) out before sending ATT WriteRsp
                // so the BLE central does not wait on Flash sector erasures for ATT WriteRsp.
                let mut cmd_buf = [0u8; 40];
                let cmd_len = write_ev.with_data(|offset, data| {
                    if offset != 0 || data.len() > cmd_buf.len() {
                        None
                    } else {
                        cmd_buf[..data.len()].copy_from_slice(data);
                        Some(data.len())
                    }
                });

                let Some(cmd_len) = cmd_len else {
                    if let Ok(reply) =
                        write_ev.reject(AttErrorCode::INVALID_ATTRIBUTE_VALUE_LENGTH)
                    {
                        reply.send().await;
                    }
                    return GattDispatchOutcome::Handled {
                        should_reboot: false,
                    };
                };

                if let Ok(reply) = write_ev.accept_unprocessed() {
                    reply.send().await;
                }

                let outcome = self
                    .engine
                    .handle_control_write(&cmd_buf[..cmd_len], Instant::now(), state_ch)
                    .await;

                self.send_notification(service, conn, outcome.notification)
                    .await;

                GattDispatchOutcome::Handled {
                    should_reboot: outcome.should_reboot,
                }
            }

            GattEvent::Write(write_ev) if write_ev.handle() == service.data.handle => {
                if !is_encrypted_and_bonded {
                    let _ = write_ev.reject(AttErrorCode::INSUFFICIENT_AUTHENTICATION);
                    return GattDispatchOutcome::Handled {
                        should_reboot: false,
                    };
                }

                // Copy incoming Write Without Response chunk (up to ATT_MTU - 3 <= 509 bytes).
                let mut chunk_buf = [0u8; 512];
                let chunk_len = write_ev.with_data(|offset, data| {
                    if offset != 0 || data.len() > chunk_buf.len() {
                        None
                    } else {
                        chunk_buf[..data.len()].copy_from_slice(data);
                        Some(data.len())
                    }
                });

                if let Ok(reply) = write_ev.accept_unprocessed() {
                    reply.send().await;
                }

                let maybe_ntf = match chunk_len {
                    Some(len) => {
                        self.engine
                            .handle_data_write(&chunk_buf[..len], Instant::now(), state_ch)
                            .await
                    }
                    None => Some(ControlNotification::Error(
                        crate::protocol::OtaErrorCode::WindowOverflow,
                    )),
                };

                if let Some(ntf) = maybe_ntf {
                    self.send_notification(service, conn, ntf).await;
                }

                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            // Accept standard GATT discovery / CCCD / other events by default.
            other => {
                if let Ok(reply) = other.accept() {
                    reply.send().await;
                }
                GattDispatchOutcome::NotForOta
            }
        }
    }

    /// Poll for transfer inactivity timeout; emits `ERROR(Timeout)` notification if expired.
    pub async fn poll_timeout<P, const N: usize>(
        &mut self,
        service: &OtaService,
        conn: &GattConnection<'_, '_, P>,
        state_ch: &OtaStateChannel<N>,
    ) where
        P: PacketPool,
    {
        if let Some(ntf) = self.engine.check_timeout(Instant::now(), state_ch) {
            self.send_notification(service, conn, ntf).await;
        }
    }

    /// Clean up any active transfer when the peer disconnects.
    pub fn on_disconnect<const N: usize>(&mut self, state_ch: &OtaStateChannel<N>) {
        self.engine.on_disconnect(state_ch);
    }

    async fn send_notification<P: PacketPool>(
        &self,
        service: &OtaService,
        conn: &GattConnection<'_, '_, P>,
        ntf: ControlNotification,
    ) {
        let mut buf = [0u8; MAX_NOTIFICATION_LEN];
        let len = ntf.encode(&mut buf);
        let _ = service
            .control_point
            .notify_raw(conn, &buf[..len], false)
            .await;
    }
}
