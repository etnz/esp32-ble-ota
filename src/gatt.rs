//! `trouble-host` GATT service definition and open-access event delegation.
//!
//! Downstream applications embed [`OtaService`] directly inside their own `#[gatt_server]`
//! alongside domain-specific services (e.g., BTHome, sensors, lighting), then delegate
//! incoming GATT events to [`OtaGattHandler`].

use embassy_time::Instant;
use trouble_host::prelude::*;

use crate::identity::{FirmwareIdentity, MAX_GATT_IDENTITY_LEN};
use crate::ota_engine::{OtaEngine, OtaFlashBackend};
use crate::protocol::{
    ControlNotification, DLE_MAX_OCTETS, DLE_MAX_TIME_US, MAX_NOTIFICATION_LEN,
};
use crate::state::OtaStateChannel;

/// Bluetooth SIG Presentation Format (`0x2904`) type code: unsigned 16-bit integer (`uint16`).
pub const GATT_FORMAT_UINT16: u8 = 0x06;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: UTF-8 string (`utf8s`).
pub const GATT_FORMAT_UTF8S: u8 = 0x19;
/// Bluetooth SIG Presentation Format (`0x2904`) type code: opaque structure (`struct`).
pub const GATT_FORMAT_STRUCT: u8 = 0x1B;
/// Bluetooth SIG Unit UUID (`0x2700`): unitless.
pub const GATT_UNIT_UNITLESS: u16 = 0x2700;
/// Bluetooth SIG Assigned Numbers namespace identifier (`0x01`).
pub const GATT_NAMESPACE_BT_SIG: u8 = 0x01;

/// Build a standard 7-byte Bluetooth SIG Characteristic Presentation Format (`0x2904`) value:
/// `[format, exponent, unit_lo, unit_hi, namespace=0x01, desc_lo=0x00, desc_hi=0x00]`.
pub const fn presentation_format(format: u8, exponent: i8, unit: u16) -> [u8; 7] {
    let unit_le = unit.to_le_bytes();
    [
        format,
        exponent as u8,
        unit_le[0],
        unit_le[1],
        GATT_NAMESPACE_BT_SIG,
        0x00,
        0x00,
    ]
}

/// Standard 7-byte `0x2904` Presentation Format for an opaque binary structure (`struct`, unitless).
pub const PRESENTATION_FORMAT_STRUCT: [u8; 7] =
    presentation_format(GATT_FORMAT_STRUCT, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for a UTF-8 string (`utf8s`, unitless).
pub const PRESENTATION_FORMAT_UTF8S: [u8; 7] =
    presentation_format(GATT_FORMAT_UTF8S, 0, GATT_UNIT_UNITLESS);
/// Standard 7-byte `0x2904` Presentation Format for an unsigned 16-bit integer (`uint16`, unitless).
pub const PRESENTATION_FORMAT_UINT16: [u8; 7] =
    presentation_format(GATT_FORMAT_UINT16, 0, GATT_UNIT_UNITLESS);

#[allow(missing_docs)]
mod service_def {
    use heapless::Vec;
    use trouble_host::prelude::*;

    use super::PRESENTATION_FORMAT_STRUCT;
    use crate::identity::MAX_GATT_IDENTITY_LEN;
    use crate::protocol::DEVICE_INFO_LEN;
    use crate::uuids::{
        OTA_CONTROL_POINT_UUID, OTA_DATA_UUID, OTA_DEVICE_INFO_UUID, OTA_FIRMWARE_IDENTITY_UUID,
        OTA_SERVICE_UUID,
    };

    /// Static `trouble-host` GATT service exposing the OTA Control Point, Data, Device Info, and
    /// Firmware Identity characteristics with open access (no pairing/bonding required) and
    /// `0x2901` User Description + `0x2904` Presentation Format descriptors on every characteristic.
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
        /// Session commands (`START`, `WINDOW_END`, `COMMIT`, `ABORT`) and flow-control/status
        /// notifications (`READY`, `CHUNK_ACK`, `WINDOW_NAK`, `COMMIT_OK`, `ERROR`).
        ///
        /// Note: backed by a tiny attribute slot because [`crate::OtaGattHandler`] reads the
        /// incoming ATT payload via `with_data` + `accept_unprocessed` to avoid duplicating a
        /// 40-byte buffer in the static GATT table.
        #[descriptor(uuid = descriptors::CHARACTERISTIC_USER_DESCRIPTION, read, type = &'static str, value = "OTA Control Point")]
        #[descriptor(uuid = descriptors::CHARACTERISTIC_PRESENTATION_FORMAT, read, type = &'static [u8], value = &PRESENTATION_FORMAT_STRUCT)]
        #[characteristic(uuid = OTA_CONTROL_POINT_UUID, write, notify)]
        pub control_point: [u8; 8],

        /// High-throughput raw firmware image chunks (`Write Without Response`).
        ///
        /// Note: backed by a 1-byte attribute slot because [`crate::OtaGattHandler`] copies
        /// incoming chunks directly into the 4 KB OTA window via `with_data` + `accept_unprocessed`.
        #[descriptor(uuid = descriptors::CHARACTERISTIC_USER_DESCRIPTION, read, type = &'static str, value = "OTA Data")]
        #[descriptor(uuid = descriptors::CHARACTERISTIC_PRESENTATION_FORMAT, read, type = &'static [u8], value = &PRESENTATION_FORMAT_STRUCT)]
        #[characteristic(uuid = OTA_DATA_UUID, write_without_response)]
        pub data: [u8; 1],

        /// Read-only OTA metadata: `[protocol_version: u8, active_slot: u8, max_slot_size: u32 LE]`.
        #[descriptor(uuid = descriptors::CHARACTERISTIC_USER_DESCRIPTION, read, type = &'static str, value = "OTA Device Info")]
        #[descriptor(uuid = descriptors::CHARACTERISTIC_PRESENTATION_FORMAT, read, type = &'static [u8], value = &PRESENTATION_FORMAT_STRUCT)]
        #[characteristic(uuid = OTA_DEVICE_INFO_UUID, read)]
        pub device_info: [u8; DEVICE_INFO_LEN],

        /// Read-only running firmware identity: `[sha256: [u8; 32], fw_name_utf8...]`.
        #[descriptor(uuid = descriptors::CHARACTERISTIC_USER_DESCRIPTION, read, type = &'static str, value = "OTA Firmware Identity")]
        #[descriptor(uuid = descriptors::CHARACTERISTIC_PRESENTATION_FORMAT, read, type = &'static [u8], value = &PRESENTATION_FORMAT_STRUCT)]
        #[characteristic(uuid = OTA_FIRMWARE_IDENTITY_UUID, read)]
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

/// Delegates BLE link DLE negotiation and OTA GATT events for any `trouble-host` application.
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

    /// Configure a newly accepted connection for high-throughput BLE OTA by negotiating
    /// BLE 4.2+ Data Length Extension (`251` octets / `2120 us`).
    pub async fn on_connect<C, P>(
        &mut self,
        conn: &GattConnection<'_, '_, P>,
        stack: &Stack<'_, C, P>,
    ) where
        C: Controller
            + bt_hci::controller::ControllerCmdSync<bt_hci::cmd::le::LeSetDataLength>
            + bt_hci::controller::ControllerCmdSync<bt_hci::cmd::le::LeReadLocalSupportedFeatures>,
        P: PacketPool,
    {
        Self::request_dle(conn, stack).await;
    }

    /// Negotiate BLE 4.2+ Data Length Extension (`251` octets / `2120 us`) for high-throughput OTA.
    pub async fn request_dle<C, P>(conn: &GattConnection<'_, '_, P>, stack: &Stack<'_, C, P>)
    where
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

    /// Returns `true` if `handle` belongs to any characteristic or descriptor (including the
    /// Control Point CCCD `0x2902`) of [`OtaService`].
    pub fn is_ota_handle(service: &OtaService, handle: u16) -> bool {
        handle == service.control_point.handle
            || service.control_point.cccd_handle == Some(handle)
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
        state_ch: &OtaStateChannel<N>,
    ) -> GattDispatchOutcome
    where
        P: PacketPool,
    {
        match event {
            GattEvent::Read(read_ev) if read_ev.handle() == service.device_info.handle => {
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

            GattEvent::Read(read_ev)
                if service.control_point.cccd_handle == Some(read_ev.handle()) =>
            {
                if let Ok(reply) = read_ev.accept() {
                    reply.send().await;
                }
                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            GattEvent::Write(write_ev)
                if service.control_point.cccd_handle == Some(write_ev.handle()) =>
            {
                if let Ok(reply) = write_ev.accept() {
                    reply.send().await;
                }
                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            GattEvent::Write(write_ev) if write_ev.handle() == service.control_point.handle => {
                // Copy the small control payload (max 37 bytes) out before sending ATT WriteRsp
                // so the BLE central does not wait on Flash sector erase/write/verify for ATT WriteRsp.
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

                if let Some(len) = chunk_len {
                    if let Some(ntf) = self
                        .engine
                        .handle_data_write(&chunk_buf[..len], Instant::now(), state_ch)
                        .await
                    {
                        self.send_notification(service, conn, ntf).await;
                    }
                }

                GattDispatchOutcome::Handled {
                    should_reboot: false,
                }
            }

            // Accept standard GATT discovery / other events by default.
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

    /// Clean up any active transfer when the peer disconnects (preserving the resume checkpoint).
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
