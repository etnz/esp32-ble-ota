//! BLE GATT wire protocol definitions, opcodes, and Little-Endian codecs.
//!
//! All multi-byte integer fields are encoded in **Little-Endian (LE)** byte order.

use crate::partitions::OtaSlot;

/// Current OTA GATT wire protocol version reported in Device Info.
pub const PROTOCOL_VERSION: u8 = 1;

/// Synchronized transfer window size in bytes (4 KB = one SPI Flash erase sector).
pub const WINDOW_SIZE: usize = 4096;

/// Minimum required ATT MTU in bytes.
pub const MIN_ATT_MTU: u16 = 247;

/// Maximum supported ATT MTU in bytes.
pub const MAX_ATT_MTU: u16 = 512;

/// BLE 4.2+ Data Length Extension (DLE) maximum link-layer payload octets.
pub const DLE_MAX_OCTETS: u16 = 251;

/// BLE 4.2+ Data Length Extension (DLE) maximum TX/RX time on 1M PHY (microseconds).
pub const DLE_MAX_TIME_US: u16 = 2120;

/// Complete Local Name advertised by `ble-ota-bootstrap`.
pub const BOOTSTRAP_DEVICE_NAME: &str = "ESP32-BLE-OTA";

/// Default inactivity timeout during an active OTA transfer (seconds).
pub const DEFAULT_TRANSFER_TIMEOUT_SECS: u64 = 30;

/// Control Point command opcode: `START` (`[0x01, image_size: u32 LE, sha256: [u8; 32]]`).
pub const CMD_START: u8 = 0x01;
/// Control Point command opcode: `COMMIT` (`[0x02]`).
pub const CMD_COMMIT: u8 = 0x02;
/// Control Point command opcode: `ABORT` (`[0x03]`).
pub const CMD_ABORT: u8 = 0x03;

/// Control Point notification opcode: `READY` (`[0x81]`).
pub const EVT_READY: u8 = 0x81;
/// Control Point notification opcode: `CHUNK_ACK` (`[0x82, bytes_written: u32 LE]`).
pub const EVT_CHUNK_ACK: u8 = 0x82;
/// Control Point notification opcode: `COMMIT_OK` (`[0x83]`).
pub const EVT_COMMIT_OK: u8 = 0x83;
/// Control Point notification opcode: `ERROR` (`[0xFF, error_code: u8]`).
pub const EVT_ERROR: u8 = 0xFF;

/// Exact byte length of a `START` command payload.
pub const START_CMD_LEN: usize = 1 + 4 + 32;
/// Exact byte length of a `COMMIT` command payload.
pub const COMMIT_CMD_LEN: usize = 1;
/// Exact byte length of an `ABORT` command payload.
pub const ABORT_CMD_LEN: usize = 1;
/// Exact byte length of the `Device Info` characteristic payload.
pub const DEVICE_INFO_LEN: usize = 1 + 1 + 4;
/// Maximum byte length of any Control Point notification payload.
pub const MAX_NOTIFICATION_LEN: usize = 5;

/// Wire-level OTA error codes carried in `ERROR` (`[0xFF, error_code]`) notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaErrorCode {
    /// Unknown opcode or malformed command length.
    InvalidCommand = 0x01,
    /// Command or data packet received in an incompatible session state.
    InvalidState = 0x02,
    /// Declared image size is zero or otherwise invalid.
    InvalidImageSize = 0x03,
    /// Declared image size exceeds the inactive OTA partition capacity.
    ImageTooLarge = 0x04,
    /// SPI Flash erase, write, or read failure.
    FlashError = 0x05,
    /// SHA-256 verification after Flash readback did not match `START` digest.
    HashMismatch = 0x06,
    /// Received more bytes than permitted for the current 4 KB window or total image size.
    WindowOverflow = 0x07,
    /// `COMMIT` received before all declared image bytes were written and acknowledged.
    IncompleteImage = 0x08,
    /// Transfer timed out waiting for the next packet or command.
    Timeout = 0x09,
    /// Peer is not bonded/encrypted or not permitted to access OTA characteristics.
    NotAuthorized = 0x0A,
    /// Atomic `otadata` boot-slot update failed.
    SlotSwitchError = 0x0B,
    /// Session was explicitly aborted by the central via `ABORT` (`0x03`).
    Aborted = 0x0C,
}

impl OtaErrorCode {
    /// Wire byte representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for OtaErrorCode {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::InvalidCommand),
            0x02 => Ok(Self::InvalidState),
            0x03 => Ok(Self::InvalidImageSize),
            0x04 => Ok(Self::ImageTooLarge),
            0x05 => Ok(Self::FlashError),
            0x06 => Ok(Self::HashMismatch),
            0x07 => Ok(Self::WindowOverflow),
            0x08 => Ok(Self::IncompleteImage),
            0x09 => Ok(Self::Timeout),
            0x0A => Ok(Self::NotAuthorized),
            0x0B => Ok(Self::SlotSwitchError),
            0x0C => Ok(Self::Aborted),
            _ => Err(()),
        }
    }
}

/// Decoded command written by a BLE central to the **Control Point** characteristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    /// Start a new OTA update session.
    Start {
        /// Total raw firmware image size in bytes.
        image_size: u32,
        /// Expected SHA-256 digest of the complete firmware image.
        sha256: [u8; 32],
    },
    /// Verify the written firmware image via Flash readback SHA-256 and activate the new slot.
    Commit,
    /// Abort the active OTA session, leaving `otadata` untouched.
    Abort,
}

impl ControlCommand {
    /// Decode a Control Point write payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, OtaErrorCode> {
        let (&opcode, rest) = bytes.split_first().ok_or(OtaErrorCode::InvalidCommand)?;
        match opcode {
            CMD_START => {
                if bytes.len() != START_CMD_LEN {
                    return Err(OtaErrorCode::InvalidCommand);
                }
                let image_size = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let mut sha256 = [0u8; 32];
                sha256.copy_from_slice(&rest[4..36]);
                Ok(Self::Start { image_size, sha256 })
            }
            CMD_COMMIT => {
                if bytes.len() != COMMIT_CMD_LEN {
                    return Err(OtaErrorCode::InvalidCommand);
                }
                Ok(Self::Commit)
            }
            CMD_ABORT => {
                if bytes.len() != ABORT_CMD_LEN {
                    return Err(OtaErrorCode::InvalidCommand);
                }
                Ok(Self::Abort)
            }
            _ => Err(OtaErrorCode::InvalidCommand),
        }
    }

    /// Encode this command into `out`, returning the number of bytes written.
    ///
    /// Returns `None` if `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        match self {
            Self::Start { image_size, sha256 } => {
                if out.len() < START_CMD_LEN {
                    return None;
                }
                out[0] = CMD_START;
                out[1..5].copy_from_slice(&image_size.to_le_bytes());
                out[5..37].copy_from_slice(sha256);
                Some(START_CMD_LEN)
            }
            Self::Commit => {
                if out.len() < COMMIT_CMD_LEN {
                    return None;
                }
                out[0] = CMD_COMMIT;
                Some(COMMIT_CMD_LEN)
            }
            Self::Abort => {
                if out.len() < ABORT_CMD_LEN {
                    return None;
                }
                out[0] = CMD_ABORT;
                Some(ABORT_CMD_LEN)
            }
        }
    }
}

/// Flow-control or status notification emitted on the **Control Point** characteristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlNotification {
    /// Inactive slot erased and ready to accept windowed firmware data (`[0x81]`).
    Ready,
    /// Current 4 KB window (or final partial window) flushed to Flash (`[0x82, bytes_written LE]`).
    ChunkAck {
        /// Cumulative firmware bytes persisted to Flash so far.
        bytes_written: u32,
    },
    /// SHA-256 verified and `otadata` atomically switched; reboot imminent (`[0x83]`).
    CommitOk,
    /// Operation aborted or failed (`[0xFF, error_code]`).
    Error(OtaErrorCode),
}

impl ControlNotification {
    /// Encode this notification into `out`, returning the exact byte length written (1, 2, or 5).
    pub fn encode(&self, out: &mut [u8; MAX_NOTIFICATION_LEN]) -> usize {
        match self {
            Self::Ready => {
                out[0] = EVT_READY;
                1
            }
            Self::ChunkAck { bytes_written } => {
                out[0] = EVT_CHUNK_ACK;
                out[1..5].copy_from_slice(&bytes_written.to_le_bytes());
                5
            }
            Self::CommitOk => {
                out[0] = EVT_COMMIT_OK;
                1
            }
            Self::Error(code) => {
                out[0] = EVT_ERROR;
                out[1] = code.as_u8();
                2
            }
        }
    }

    /// Decode a Control Point notification payload (useful for central clients and tests).
    pub fn decode(bytes: &[u8]) -> Result<Self, OtaErrorCode> {
        let (&opcode, rest) = bytes.split_first().ok_or(OtaErrorCode::InvalidCommand)?;
        match opcode {
            EVT_READY if rest.is_empty() => Ok(Self::Ready),
            EVT_CHUNK_ACK if rest.len() == 4 => Ok(Self::ChunkAck {
                bytes_written: u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]),
            }),
            EVT_COMMIT_OK if rest.is_empty() => Ok(Self::CommitOk),
            EVT_ERROR if rest.len() == 1 => {
                let code = OtaErrorCode::try_from(rest[0]).map_err(|_| OtaErrorCode::InvalidCommand)?;
                Ok(Self::Error(code))
            }
            _ => Err(OtaErrorCode::InvalidCommand),
        }
    }
}

/// Payload exposed by the **Device Info** characteristic (`Read`, Encrypted / Bonded).
///
/// Wire layout (6 bytes, Little-Endian):
/// - Byte `0`: `protocol_version` (`u8`)
/// - Byte `1`: `active_slot` (`0` = `ota_0`, `1` = `ota_1`)
/// - Bytes `2..6`: `max_slot_size` (`u32` LE, maximum target partition capacity in bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    /// OTA wire protocol version ([`PROTOCOL_VERSION`]).
    pub protocol_version: u8,
    /// Currently executing OTA slot (`Slot0` or `Slot1`).
    pub active_slot: OtaSlot,
    /// Maximum byte capacity of the inactive target OTA partition.
    pub max_slot_size: u32,
}

impl DeviceInfo {
    /// Construct a `DeviceInfo` using [`PROTOCOL_VERSION`].
    pub const fn new(active_slot: OtaSlot, max_slot_size: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            active_slot,
            max_slot_size,
        }
    }

    /// Encode into the 6-byte Little-Endian wire representation.
    pub const fn encode(&self) -> [u8; DEVICE_INFO_LEN] {
        let cap = self.max_slot_size.to_le_bytes();
        [
            self.protocol_version,
            self.active_slot.as_u8(),
            cap[0],
            cap[1],
            cap[2],
            cap[3],
        ]
    }

    /// Decode from a 6-byte Little-Endian slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, OtaErrorCode> {
        if bytes.len() != DEVICE_INFO_LEN {
            return Err(OtaErrorCode::InvalidCommand);
        }
        let active_slot = OtaSlot::try_from(bytes[1]).map_err(|_| OtaErrorCode::InvalidCommand)?;
        let max_slot_size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        Ok(Self {
            protocol_version: bytes[0],
            active_slot,
            max_slot_size,
        })
    }
}
