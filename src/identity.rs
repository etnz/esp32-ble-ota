//! Shared BLE Legacy + BLE 5.0 Extended Advertising firmware-identity broadcast,
//! ESP-IDF application binary validation, and active-partition SHA-256.
//!
//! Defines a single uniform wire convention shared across `ble-ota-bootstrap` and every
//! downstream firmware (such as `plante`) so both **Bluetooth 4.2** passive scanners (e.g.
//! Raspberry Pi Zero 2 W / `laconciergerie`) and **Bluetooth 5.x** scanners / OTA watchers can
//! discover every device and parse its firmware identity.

use embedded_storage::nor_flash::ReadNorFlash;
use heapless::String;
use sha2::{Digest, Sha256};
use trouble_host::prelude::*;

use crate::partitions::{FLASH_SECTOR_SIZE, align_up_word};
use crate::protocol::BOOTSTRAP_DEVICE_NAME;
use crate::uuids::OTA_SERVICE_UUID_BYTES;

/// Canonical firmware archetype name broadcast by `ble-ota-bootstrap`.
pub const BOOTSTRAP_FIRMWARE_NAME: &str = "ble-ota-bootstrap";

/// Bluetooth SIG reserved Company ID (`0xFFFF`, internal/prototype use) for Manufacturer
/// Specific Data (`0xFF`) carrying shared `esp32-ble-ota` firmware identity.
pub const IDENTITY_COMPANY_ID: u16 = 0xFFFF;

/// First payload byte inside Manufacturer Specific Data identifying an `esp32-ble-ota` record (`'O'`).
pub const IDENTITY_MAGIC: u8 = 0x4F;

/// Wire format version for the shared firmware-identity broadcast payload.
pub const IDENTITY_VERSION: u8 = 0x01;

/// Record kind for the compact identity carried in legacy `ADV_IND` / `SCAN_RSP` (8-char hex prefix).
pub const IDENTITY_KIND_SHORT: u8 = 0x01;

/// Record kind for the full identity carried in extended `AUX_SCAN_RSP` (64-char full hex).
pub const IDENTITY_KIND_FULL: u8 = 0x02;

/// Number of leading lowercase ASCII hex characters broadcast in the compact record.
pub const SHORT_SHA256_HEX_LEN: usize = 8;

/// Number of lowercase ASCII hex characters in a complete SHA-256 digest (`AUX_SCAN_RSP`).
pub const FULL_SHA256_HEX_LEN: usize = 64;

/// Maximum UTF-8 byte length of a firmware archetype name (e.g., `"ble-ota-bootstrap"`, `"plante"`).
pub const MAX_FIRMWARE_NAME_LEN: usize = 32;

/// Maximum unfragmented BLE 5.0 Extended Advertising / Scan Response payload size over ESP32 HCI.
pub const EXT_ADV_MAX_LEN: usize = 251;

/// Maximum GATT payload length for the `OTA_FIRMWARE_IDENTITY_UUID` characteristic (`32 + 32`).
pub const MAX_GATT_IDENTITY_LEN: usize = 32 + MAX_FIRMWARE_NAME_LEN;

/// Fixed 3-byte prefix inside Manufacturer Specific Data (`[magic, version, kind]`).
const MFG_HEADER_LEN: usize = 3;

/// ESP-IDF application binary header magic byte (`0xE9`).
pub const ESP_IMAGE_HEADER_MAGIC: u8 = 0xE9;
/// Size of `esp_image_header_t` in bytes.
pub const ESP_IMAGE_HEADER_LEN: usize = 24;
/// Size of `esp_image_segment_header_t` in bytes (`load_addr: u32, data_len: u32`).
pub const ESP_IMAGE_SEGMENT_HEADER_LEN: usize = 8;
/// Maximum segment count supported by ESP-IDF's 2nd-stage bootloader (`ESP_IMAGE_MAX_SEGMENTS`).
pub const ESP_IMAGE_MAX_SEGMENTS: usize = 16;
/// Initial XOR checksum seed defined by ESP-IDF (`ESP_CHECKSUM_MAGIC`).
pub const ESP_IMAGE_CHECKSUM_MAGIC: u8 = 0xEF;
/// Size of the appended ESP-IDF SHA-256 trailer in bytes when `hash_appended != 0`.
pub const ESP_IMAGE_HASH_TRAILER_LEN: u32 = 32;

/// Word-aligned 4 KB buffer for streaming Flash reads during active-partition SHA-256 hashing.
#[repr(C, align(4))]
struct AlignedReadBuf {
    bytes: [u8; FLASH_SECTOR_SIZE],
}

/// Errors returned when constructing, encoding, or decoding a [`FirmwareIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// Firmware name is empty or exceeds [`MAX_FIRMWARE_NAME_LEN`] bytes.
    InvalidName,
    /// Output buffer is too small for the encoded record.
    BufferTooSmall,
    /// Input record has invalid magic, version, kind, length, hex characters, or UTF-8.
    MalformedRecord,
}

/// Errors returned while parsing or validating an ESP-IDF application image in Flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageHashError<E> {
    /// Underlying SPI Flash read error.
    Flash(E),
    /// Partition does not begin with a valid ESP-IDF `0xE9` image header, segment chain is invalid,
    /// or image length does not match expected bounds.
    InvalidImageHeader,
    /// Image `chip_id` does not match the running ESP32 SoC.
    ChipIdMismatch {
        /// Expected `esp_chip_id_t` for the running chip.
        expected: u16,
        /// Actual `chip_id` found in the image header.
        found: u16,
    },
    /// ESP-IDF XOR checksum byte at the end of the padded segment block did not match.
    ChecksumMismatch,
    /// Appended 32-byte ESP-IDF SHA-256 body hash trailer did not match the image body.
    AppendedHashMismatch,
}

/// Parsed summary of a validated ESP-IDF application image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspImageSummary {
    /// Target `esp_chip_id_t` declared in the image header (`hdr[12..14]` LE).
    pub chip_id: u16,
    /// Number of ELF segments in the image (`1..=16`).
    pub segment_count: u8,
    /// Byte length up to and including the 16-byte aligned XOR checksum byte (before optional SHA-256).
    pub padded_len: u32,
    /// Whether the 32-byte ESP-IDF SHA-256 body hash trailer is appended.
    pub hash_appended: bool,
    /// Total exact byte length of the `firmware.bin` image.
    pub total_len: u32,
}

/// Shared firmware archetype identity: static firmware name + full 32-byte active-partition SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareIdentity {
    firmware_name: String<MAX_FIRMWARE_NAME_LEN>,
    sha256: [u8; 32],
}

impl FirmwareIdentity {
    /// Construct a new [`FirmwareIdentity`] from a UTF-8 firmware name and 32-byte SHA-256 digest.
    pub fn new(name: &str, sha256: [u8; 32]) -> Result<Self, IdentityError> {
        if name.is_empty() || name.len() > MAX_FIRMWARE_NAME_LEN {
            return Err(IdentityError::InvalidName);
        }
        let mut firmware_name = String::new();
        firmware_name
            .push_str(name)
            .map_err(|_| IdentityError::InvalidName)?;
        Ok(Self {
            firmware_name,
            sha256,
        })
    }

    /// Static firmware archetype name (e.g., `"ble-ota-bootstrap"`, `"plante"`).
    pub fn firmware_name(&self) -> &str {
        self.firmware_name.as_str()
    }

    /// Full 32-byte SHA-256 digest of the running `firmware.bin` image.
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Full 64-byte lowercase ASCII hexadecimal encoding of [`Self::sha256`].
    pub fn sha256_hex(&self) -> [u8; FULL_SHA256_HEX_LEN] {
        let mut out = [0u8; FULL_SHA256_HEX_LEN];
        encode_hex_lower(&self.sha256, &mut out);
        out
    }

    /// Leading 8-byte lowercase ASCII hexadecimal prefix of [`Self::sha256`].
    pub fn short_sha256_hex(&self) -> [u8; SHORT_SHA256_HEX_LEN] {
        let mut out = [0u8; SHORT_SHA256_HEX_LEN];
        encode_hex_lower(&self.sha256[..SHORT_SHA256_HEX_LEN / 2], &mut out);
        out
    }

    /// Encode the compact Manufacturer Specific Data payload (excluding the 2-byte Company ID):
    /// `[0x4F, 0x01, 0x01, short_hex[0..8], fw_name_utf8...]`.
    pub fn encode_short_mfg_payload(&self, out: &mut [u8]) -> Result<usize, IdentityError> {
        let name = self.firmware_name.as_bytes();
        let total = MFG_HEADER_LEN + SHORT_SHA256_HEX_LEN + name.len();
        if out.len() < total {
            return Err(IdentityError::BufferTooSmall);
        }
        out[0] = IDENTITY_MAGIC;
        out[1] = IDENTITY_VERSION;
        out[2] = IDENTITY_KIND_SHORT;
        let short_hex = self.short_sha256_hex();
        out[3..3 + SHORT_SHA256_HEX_LEN].copy_from_slice(&short_hex);
        out[3 + SHORT_SHA256_HEX_LEN..total].copy_from_slice(name);
        Ok(total)
    }

    /// Encode the full Manufacturer Specific Data payload (excluding the 2-byte Company ID):
    /// `[0x4F, 0x01, 0x02, full_hex[0..64], fw_name_utf8...]`.
    pub fn encode_full_mfg_payload(&self, out: &mut [u8]) -> Result<usize, IdentityError> {
        let name = self.firmware_name.as_bytes();
        let total = MFG_HEADER_LEN + FULL_SHA256_HEX_LEN + name.len();
        if out.len() < total {
            return Err(IdentityError::BufferTooSmall);
        }
        out[0] = IDENTITY_MAGIC;
        out[1] = IDENTITY_VERSION;
        out[2] = IDENTITY_KIND_FULL;
        let full_hex = self.sha256_hex();
        out[3..3 + FULL_SHA256_HEX_LEN].copy_from_slice(&full_hex);
        out[3 + FULL_SHA256_HEX_LEN..total].copy_from_slice(name);
        Ok(total)
    }

    /// Encode the GATT `OTA_FIRMWARE_IDENTITY_UUID` characteristic value:
    /// `[sha256: [u8; 32], fw_name_utf8...]`.
    pub fn encode_gatt_value(&self, out: &mut [u8]) -> Result<usize, IdentityError> {
        let name = self.firmware_name.as_bytes();
        let total = 32 + name.len();
        if out.len() < total {
            return Err(IdentityError::BufferTooSmall);
        }
        out[..32].copy_from_slice(&self.sha256);
        out[32..total].copy_from_slice(name);
        Ok(total)
    }

    /// Decode a GATT `OTA_FIRMWARE_IDENTITY_UUID` characteristic value.
    pub fn decode_gatt_value(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() <= 32 || bytes.len() > MAX_GATT_IDENTITY_LEN {
            return Err(IdentityError::MalformedRecord);
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[..32]);
        let name = core::str::from_utf8(&bytes[32..]).map_err(|_| IdentityError::MalformedRecord)?;
        Self::new(name, sha256)
    }
}

/// Decoded shared firmware identity record parsed from Manufacturer Specific Data (`0xFF`, CID `0xFFFF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedIdentity {
    /// Compact record from legacy `ADV_IND` / `SCAN_RSP` carrying an 8-char lowercase hex prefix.
    Short {
        /// First 8 lowercase ASCII hex characters of the active-partition SHA-256.
        sha256_hex_prefix: [u8; SHORT_SHA256_HEX_LEN],
        /// Static UTF-8 firmware archetype name.
        firmware_name: String<MAX_FIRMWARE_NAME_LEN>,
    },
    /// Full record from extended `AUX_SCAN_RSP` carrying the complete 64-char lowercase hex SHA-256.
    Full {
        /// Complete 64 lowercase ASCII hex characters of the active-partition SHA-256.
        sha256_hex: [u8; FULL_SHA256_HEX_LEN],
        /// Static UTF-8 firmware archetype name.
        firmware_name: String<MAX_FIRMWARE_NAME_LEN>,
    },
}

impl DecodedIdentity {
    /// Decode a Manufacturer Specific Data payload (the slice **after** the 2-byte Company ID `0xFFFF`).
    pub fn decode_mfg_payload(payload: &[u8]) -> Result<Self, IdentityError> {
        if payload.len() < MFG_HEADER_LEN {
            return Err(IdentityError::MalformedRecord);
        }
        if payload[0] != IDENTITY_MAGIC || payload[1] != IDENTITY_VERSION {
            return Err(IdentityError::MalformedRecord);
        }
        match payload[2] {
            IDENTITY_KIND_SHORT => {
                let min_len = MFG_HEADER_LEN + SHORT_SHA256_HEX_LEN + 1;
                if payload.len() < min_len {
                    return Err(IdentityError::MalformedRecord);
                }
                let hex_slice = &payload[3..3 + SHORT_SHA256_HEX_LEN];
                if !hex_slice.iter().all(|&b| is_lower_hex(b)) {
                    return Err(IdentityError::MalformedRecord);
                }
                let name_str = core::str::from_utf8(&payload[3 + SHORT_SHA256_HEX_LEN..])
                    .map_err(|_| IdentityError::MalformedRecord)?;
                if name_str.is_empty() || name_str.len() > MAX_FIRMWARE_NAME_LEN {
                    return Err(IdentityError::MalformedRecord);
                }
                let mut sha256_hex_prefix = [0u8; SHORT_SHA256_HEX_LEN];
                sha256_hex_prefix.copy_from_slice(hex_slice);
                let mut firmware_name = String::new();
                firmware_name
                    .push_str(name_str)
                    .map_err(|_| IdentityError::MalformedRecord)?;
                Ok(Self::Short {
                    sha256_hex_prefix,
                    firmware_name,
                })
            }
            IDENTITY_KIND_FULL => {
                let min_len = MFG_HEADER_LEN + FULL_SHA256_HEX_LEN + 1;
                if payload.len() < min_len {
                    return Err(IdentityError::MalformedRecord);
                }
                let hex_slice = &payload[3..3 + FULL_SHA256_HEX_LEN];
                if !hex_slice.iter().all(|&b| is_lower_hex(b)) {
                    return Err(IdentityError::MalformedRecord);
                }
                let name_str = core::str::from_utf8(&payload[3 + FULL_SHA256_HEX_LEN..])
                    .map_err(|_| IdentityError::MalformedRecord)?;
                if name_str.is_empty() || name_str.len() > MAX_FIRMWARE_NAME_LEN {
                    return Err(IdentityError::MalformedRecord);
                }
                let mut sha256_hex = [0u8; FULL_SHA256_HEX_LEN];
                sha256_hex.copy_from_slice(hex_slice);
                let mut firmware_name = String::new();
                firmware_name
                    .push_str(name_str)
                    .map_err(|_| IdentityError::MalformedRecord)?;
                Ok(Self::Full {
                    sha256_hex,
                    firmware_name,
                })
            }
            _ => Err(IdentityError::MalformedRecord),
        }
    }
}

/// Maximum legacy BLE 4.x advertising / scan-response payload size (31 bytes).
const LEGACY_ADV_LIMIT: usize = 31;

/// Encoded dual-set advertising payloads:
/// - **Set 0**: Legacy Connectable & Scannable (`ADV_IND` <= 31 B + `SCAN_RSP` <= 31 B) for full
///   Bluetooth 4.2 (`laconciergerie` / Raspberry Pi) + 5.x compatibility.
/// - **Set 1**: BLE 5.0 Extended Scannable (`AUX_SCAN_RSP` <= 251 B) carrying the full 64-char
///   SHA-256 firmware identity for BT 5.x scanners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedAdvertisementPair {
    /// Raw legacy `ADV_IND` payload for Set 0 (<= 31 bytes: Flags + app data + optional short identity).
    pub adv_data: [u8; LEGACY_ADV_LIMIT],
    /// Valid byte length inside [`Self::adv_data`] (`<= 31`).
    pub adv_len: usize,
    /// Raw legacy `SCAN_RSP` payload for Set 0 (<= 31 bytes: Local Name + optional short identity).
    pub legacy_scan_data: [u8; LEGACY_ADV_LIMIT],
    /// Valid byte length inside [`Self::legacy_scan_data`] (`<= 31`).
    pub legacy_scan_len: usize,
    /// Raw extended `AUX_SCAN_RSP` payload for Set 1 (<= 251 bytes: full 64-char hex SHA-256 + fw name).
    pub scan_data: [u8; EXT_ADV_MAX_LEN],
    /// Valid byte length inside [`Self::scan_data`].
    pub scan_len: usize,
}

impl ExtendedAdvertisementPair {
    /// Build a uniform Legacy + BLE 5 Extended Advertising pair shared by `ble-ota-bootstrap` and
    /// all downstream firmwares.
    pub fn build(
        local_name: &str,
        identity: &FirmwareIdentity,
        extra_adv_structures: &[AdStructure<'_>],
    ) -> Result<Self, AdvertisementDataError> {
        let mut short_buf = [0u8; MFG_HEADER_LEN + SHORT_SHA256_HEX_LEN + MAX_FIRMWARE_NAME_LEN];
        let short_len = identity
            .encode_short_mfg_payload(&mut short_buf)
            .map_err(|_| AdvertisementDataError::TooLong)?;

        let mut full_buf = [0u8; MFG_HEADER_LEN + FULL_SHA256_HEX_LEN + MAX_FIRMWARE_NAME_LEN];
        let full_len = identity
            .encode_full_mfg_payload(&mut full_buf)
            .map_err(|_| AdvertisementDataError::TooLong)?;

        // Set 0 Legacy ADV_IND (<= 31 B): Flags + extra_adv_structures + optional compact identity.
        let mut adv_data = [0u8; LEGACY_ADV_LIMIT];
        let mut adv_len = AdStructure::encode_slice(
            &[AdStructure::Flags(
                LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED,
            )],
            &mut adv_data,
        )
        .map_err(|_| AdvertisementDataError::TooLong)?;

        if !extra_adv_structures.is_empty() {
            let extra_len =
                AdStructure::encode_slice(extra_adv_structures, &mut adv_data[adv_len..])
                    .map_err(|_| AdvertisementDataError::TooLong)?;
            adv_len += extra_len;
        }

        let short_ad = [AdStructure::ManufacturerSpecificData {
            company_identifier: IDENTITY_COMPANY_ID,
            payload: &short_buf[..short_len],
        }];
        let mut short_placed = false;
        if let Ok(short_ad_len) = AdStructure::encode_slice(&short_ad, &mut adv_data[adv_len..]) {
            adv_len += short_ad_len;
            short_placed = true;
        }

        // Set 0 Legacy SCAN_RSP (<= 31 B): Complete or UTF-8-safe Shortened Local Name.
        let mut legacy_scan_data = [0u8; LEGACY_ADV_LIMIT];
        let max_name_bytes = LEGACY_ADV_LIMIT - 2; // 2-byte AD header (length + type)
        let name_ad = if local_name.len() <= max_name_bytes {
            AdStructure::CompleteLocalName(local_name.as_bytes())
        } else {
            let truncated = truncate_utf8_bytes(local_name, max_name_bytes);
            AdStructure::ShortenedLocalName(truncated)
        };
        let mut legacy_scan_len = AdStructure::encode_slice(&[name_ad], &mut legacy_scan_data)
            .map_err(|_| AdvertisementDataError::TooLong)?;

        if !short_placed {
            if let Ok(short_ad_len) =
                AdStructure::encode_slice(&short_ad, &mut legacy_scan_data[legacy_scan_len..])
            {
                legacy_scan_len += short_ad_len;
            }
        }

        // Set 1 Extended AUX_SCAN_RSP (<= 251 B): Full 64-char hex SHA-256 + firmware name.
        let mut scan_data = [0u8; EXT_ADV_MAX_LEN];
        let scan_len = AdStructure::encode_slice(
            &[AdStructure::ManufacturerSpecificData {
                company_identifier: IDENTITY_COMPANY_ID,
                payload: &full_buf[..full_len],
            }],
            &mut scan_data,
        )
        .map_err(|_| AdvertisementDataError::TooLong)?;

        Ok(Self {
            adv_data,
            adv_len,
            legacy_scan_data,
            legacy_scan_len,
            scan_data,
            scan_len,
        })
    }

    /// Build the canonical Legacy + Extended Advertising pair for `ble-ota-bootstrap`.
    pub fn build_bootstrap(identity: &FirmwareIdentity) -> Result<Self, AdvertisementDataError> {
        Self::build(
            BOOTSTRAP_DEVICE_NAME,
            identity,
            &[AdStructure::CompleteServiceUuids128(&[OTA_SERVICE_UUID_BYTES])],
        )
    }

    /// Slice of encoded legacy `ADV_IND` bytes (Set 0, <= 31 B).
    pub fn adv_bytes(&self) -> &[u8] {
        &self.adv_data[..self.adv_len]
    }

    /// Slice of encoded legacy `SCAN_RSP` bytes (Set 0, <= 31 B).
    pub fn legacy_scan_bytes(&self) -> &[u8] {
        &self.legacy_scan_data[..self.legacy_scan_len]
    }

    /// Slice of encoded extended `AUX_SCAN_RSP` bytes (Set 1, <= 251 B).
    pub fn scan_bytes(&self) -> &[u8] {
        &self.scan_data[..self.scan_len]
    }

    /// Build the 2-element `trouble-host` [`AdvertisementSet`] array ready for
    /// `peripheral.advertise_ext(&sets, &mut handles)`.
    pub fn as_advertisement_sets(&self, params: AdvertisementParameters) -> [AdvertisementSet<'_>; 2] {
        [
            AdvertisementSet {
                params,
                data: Advertisement::ConnectableScannableUndirected {
                    adv_data: self.adv_bytes(),
                    scan_data: self.legacy_scan_bytes(),
                },
                address: None,
            },
            AdvertisementSet {
                params,
                data: Advertisement::ExtNonconnectableScannableUndirected {
                    scan_data: self.scan_bytes(),
                },
                address: None,
            },
        ]
    }
}

/// Truncate `s` to at most `max_bytes` without splitting a multi-byte UTF-8 codepoint.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &[u8] {
    let bytes = s.as_bytes();
    if bytes.len() <= max_bytes {
        return bytes;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &bytes[..end]
}

/// Parse the ESP-IDF application binary header (`0xE9` + segment headers + 16-byte checksum pad
/// + optional 32-byte appended SHA-256 trailer) at `slot_offset` to determine its structure and
/// exact byte length.
pub fn parse_esp_image_summary<F: ReadNorFlash>(
    flash: &mut F,
    slot_offset: u32,
    slot_size: u32,
) -> Result<EspImageSummary, ImageHashError<F::Error>> {
    if slot_size < ESP_IMAGE_HEADER_LEN as u32 {
        return Err(ImageHashError::InvalidImageHeader);
    }

    let mut hdr = [0u8; ESP_IMAGE_HEADER_LEN];
    flash
        .read(slot_offset, &mut hdr)
        .map_err(ImageHashError::Flash)?;

    if hdr[0] != ESP_IMAGE_HEADER_MAGIC {
        return Err(ImageHashError::InvalidImageHeader);
    }

    let segment_count = hdr[1];
    let chip_id = u16::from_le_bytes([hdr[12], hdr[13]]);
    let hash_appended = hdr[23] != 0;
    if segment_count == 0 || (segment_count as usize) > ESP_IMAGE_MAX_SEGMENTS {
        return Err(ImageHashError::InvalidImageHeader);
    }

    let mut rel_offset: u32 = ESP_IMAGE_HEADER_LEN as u32;
    let mut seg_hdr = [0u8; ESP_IMAGE_SEGMENT_HEADER_LEN];

    for _ in 0..segment_count {
        let seg_end_hdr = rel_offset
            .checked_add(ESP_IMAGE_SEGMENT_HEADER_LEN as u32)
            .ok_or(ImageHashError::InvalidImageHeader)?;
        if seg_end_hdr > slot_size {
            return Err(ImageHashError::InvalidImageHeader);
        }

        flash
            .read(slot_offset + rel_offset, &mut seg_hdr)
            .map_err(ImageHashError::Flash)?;
        let data_len = u32::from_le_bytes([seg_hdr[4], seg_hdr[5], seg_hdr[6], seg_hdr[7]]);
        if data_len % 4 != 0 {
            return Err(ImageHashError::InvalidImageHeader);
        }

        rel_offset = seg_end_hdr
            .checked_add(data_len)
            .ok_or(ImageHashError::InvalidImageHeader)?;
        if rel_offset > slot_size {
            return Err(ImageHashError::InvalidImageHeader);
        }
    }

    // ESP-IDF pads to the next 16-byte boundary with at least 1 byte reserved for the XOR checksum.
    let padded_len = rel_offset
        .checked_add(16)
        .map(|v| v & !15)
        .ok_or(ImageHashError::InvalidImageHeader)?;

    let total_len = if hash_appended {
        padded_len
            .checked_add(ESP_IMAGE_HASH_TRAILER_LEN)
            .ok_or(ImageHashError::InvalidImageHeader)?
    } else {
        padded_len
    };

    if total_len > slot_size {
        return Err(ImageHashError::InvalidImageHeader);
    }

    Ok(EspImageSummary {
        chip_id,
        segment_count,
        padded_len,
        hash_appended,
        total_len,
    })
}

/// Convenience wrapper returning only the exact byte length of the ESP-IDF image at `slot_offset`.
pub fn parse_esp_image_total_len<F: ReadNorFlash>(
    flash: &mut F,
    slot_offset: u32,
    slot_size: u32,
) -> Result<u32, ImageHashError<F::Error>> {
    Ok(parse_esp_image_summary(flash, slot_offset, slot_size)?.total_len)
}

/// Perform full ESP-IDF bootloader-grade validation of an application binary stored at
/// `[slot_offset, slot_offset + image_size)`:
///
/// 1. Validates magic `0xE9`, segment count (`1..=16`), 4-byte-aligned segment lengths, and exact
///    `total_len == image_size`.
/// 2. If `expected_chip_id` is `Some(id)`, verifies `hdr.chip_id == id`.
/// 3. Computes and verifies the ESP-IDF XOR checksum (`0xEF` XOR'd over every segment data byte)
///    against the byte at `padded_len - 1`.
/// 4. If `hash_appended != 0`, verifies the appended 32-byte SHA-256 trailer matches
///    `SHA-256(image[0..padded_len])`.
///
/// Returns `(summary, full_file_sha256)` where `full_file_sha256` matches `sha256sum firmware.bin`.
pub fn validate_esp_image<F: ReadNorFlash>(
    flash: &mut F,
    slot_offset: u32,
    image_size: u32,
    expected_chip_id: Option<u16>,
) -> Result<(EspImageSummary, [u8; 32]), ImageHashError<F::Error>> {
    let summary = parse_esp_image_summary(flash, slot_offset, image_size)?;
    if summary.total_len != image_size {
        return Err(ImageHashError::InvalidImageHeader);
    }
    if let Some(expected) = expected_chip_id {
        if summary.chip_id != expected {
            return Err(ImageHashError::ChipIdMismatch {
                expected,
                found: summary.chip_id,
            });
        }
    }

    let mut buf = AlignedReadBuf {
        bytes: [0u8; FLASH_SECTOR_SIZE],
    };

    // Walk segments to compute ESP-IDF XOR checksum over segment payload bytes only.
    let mut xor_checksum: u8 = ESP_IMAGE_CHECKSUM_MAGIC;
    let mut rel: u32 = ESP_IMAGE_HEADER_LEN as u32;
    let mut seg_hdr = [0u8; ESP_IMAGE_SEGMENT_HEADER_LEN];

    for _ in 0..summary.segment_count {
        flash
            .read(slot_offset + rel, &mut seg_hdr)
            .map_err(ImageHashError::Flash)?;
        let data_len = u32::from_le_bytes([seg_hdr[4], seg_hdr[5], seg_hdr[6], seg_hdr[7]]);
        rel += ESP_IMAGE_SEGMENT_HEADER_LEN as u32;

        let mut seg_rem = data_len;
        while seg_rem > 0 {
            let chunk = (seg_rem as usize).min(FLASH_SECTOR_SIZE);
            flash
                .read(slot_offset + rel, &mut buf.bytes[..chunk])
                .map_err(ImageHashError::Flash)?;
            for &b in &buf.bytes[..chunk] {
                xor_checksum ^= b;
            }
            rel += chunk as u32;
            seg_rem -= chunk as u32;
        }
    }

    // Read the 16-byte aligned checksum byte at `summary.padded_len - 1`.
    let checksum_word_off = (summary.padded_len - 1) & !3;
    let checksum_byte_idx = ((summary.padded_len - 1) & 3) as usize;
    let mut word = [0u8; 4];
    flash
        .read(slot_offset + checksum_word_off, &mut word)
        .map_err(ImageHashError::Flash)?;
    if word[checksum_byte_idx] != xor_checksum {
        return Err(ImageHashError::ChecksumMismatch);
    }

    // Compute body SHA-256 (0..padded_len) and complete-file SHA-256 (0..total_len).
    let mut body_hasher = Sha256::new();
    let mut offset: u32 = 0;
    while offset < summary.padded_len {
        let to_read = ((summary.padded_len - offset) as usize).min(FLASH_SECTOR_SIZE);
        let aligned_read = align_up_word(to_read);
        flash
            .read(slot_offset + offset, &mut buf.bytes[..aligned_read])
            .map_err(ImageHashError::Flash)?;
        body_hasher.update(&buf.bytes[..to_read]);
        offset += to_read as u32;
    }

    let full_sha256: [u8; 32] = if summary.hash_appended {
        let mut trailer = [0u8; ESP_IMAGE_HASH_TRAILER_LEN as usize];
        flash
            .read(slot_offset + summary.padded_len, &mut trailer)
            .map_err(ImageHashError::Flash)?;
        let expected_body_hash: [u8; 32] = body_hasher.clone().finalize().into();
        if expected_body_hash != trailer {
            return Err(ImageHashError::AppendedHashMismatch);
        }
        body_hasher.update(&trailer);
        body_hasher.finalize().into()
    } else {
        body_hasher.finalize().into()
    };

    Ok((summary, full_sha256))
}

/// Compute the exact `(image_len, sha256)` of the ESP-IDF `firmware.bin` image stored in the
/// partition `[slot_offset, slot_offset + slot_size)`.
///
/// Matches `sha256sum firmware.bin` byte-for-byte for both USB-flashed and OTA-flashed images.
pub fn compute_partition_image_sha256<F: ReadNorFlash>(
    flash: &mut F,
    slot_offset: u32,
    slot_size: u32,
) -> Result<(u32, [u8; 32]), ImageHashError<F::Error>> {
    let total_len = parse_esp_image_total_len(flash, slot_offset, slot_size)?;
    let mut hasher = Sha256::new();
    let mut buf = AlignedReadBuf {
        bytes: [0u8; FLASH_SECTOR_SIZE],
    };

    let mut offset: u32 = 0;
    while offset < total_len {
        let remaining = (total_len - offset) as usize;
        let to_read = remaining.min(FLASH_SECTOR_SIZE);
        let aligned_read = align_up_word(to_read);
        flash
            .read(slot_offset + offset, &mut buf.bytes[..aligned_read])
            .map_err(ImageHashError::Flash)?;
        hasher.update(&buf.bytes[..to_read]);
        offset += to_read as u32;
    }

    Ok((total_len, hasher.finalize().into()))
}

fn encode_hex_lower(bytes: &[u8], out: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 0x0F) as usize];
    }
}

const fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}
