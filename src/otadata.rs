//! Atomic, single-write ESP-IDF `otadata` partition entry encoding and rollback state machine.
//!
//! An ESP-IDF `otadata` partition is 8 KB (two 4 KB erase sectors at offsets `0x0000` and
//! `0x1000`), each beginning with a 32-byte `esp_ota_select_entry_t`:
//!
//! - `0..4`: `ota_seq` (`u32` LE) — monotonic counter; `((ota_seq - 1) % ota_count)` selects the slot
//! - `4..24`: `seq_label` (`[0xFF; 20]`)
//! - `24..28`: `ota_state` (`u32` LE) — `0 = New`, `1 = PendingVerify`, `2 = Valid`, `3 = Invalid`, `4 = Aborted`, `0xFFFF_FFFF = Undefined`
//! - `28..32`: `crc` (`u32` LE) — ESP-IDF `esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4)`
//!
//! By constructing the complete 32-byte entry (both new `ota_seq` AND `ota_state = New`) and
//! programming the inactive sector in a **single** erase + write, power loss can never leave a
//! newly selected slot carrying a stale `ota_state` from two OTAs ago.

use crate::partitions::OtaSlot;

/// Offset of `otadata` sector 0 relative to the start of the `otadata` partition.
pub const OTADATA_SECTOR0_OFFSET: u32 = 0x0000;
/// Offset of `otadata` sector 1 relative to the start of the `otadata` partition.
pub const OTADATA_SECTOR1_OFFSET: u32 = 0x1000;
/// Exact byte length of one `esp_ota_select_entry_t` record.
pub const OTADATA_ENTRY_LEN: usize = 32;

const UNINITIALIZED_SEQ: u32 = 0xFFFF_FFFF;

/// ESP-IDF `esp_ota_img_states_t` values stored inside `otadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OtaStateValue {
    /// Newly flashed OTA image; rollback-enabled bootloaders transition this to `PendingVerify`
    /// on first boot.
    New = 0x0,
    /// Booted for the first time under rollback protection; firmware must mark `Valid` before
    /// the next reset or the bootloader will abort it and roll back.
    PendingVerify = 0x1,
    /// Confirmed working image.
    Valid = 0x2,
    /// Explicitly rejected by the firmware; bootloader will not boot this slot again.
    Invalid = 0x3,
    /// Bootloader rolled back from this slot because it reset while `PendingVerify`.
    Aborted = 0x4,
    /// Uninitialized / legacy state (no rollback assumption).
    Undefined = 0xFFFF_FFFF,
}

impl TryFrom<u32> for OtaStateValue {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0x0 => Ok(Self::New),
            0x1 => Ok(Self::PendingVerify),
            0x2 => Ok(Self::Valid),
            0x3 => Ok(Self::Invalid),
            0x4 => Ok(Self::Aborted),
            0xFFFF_FFFF => Ok(Self::Undefined),
            _ => Err(()),
        }
    }
}

/// Decoded 32-byte `esp_ota_select_entry_t` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelectEntryRaw {
    /// Monotonic OTA sequence number (`>= 1` for a valid programmed slot).
    pub ota_seq: u32,
    /// Bootloader rollback verification state.
    pub ota_state: OtaStateValue,
}

impl OtaSelectEntryRaw {
    /// Parse and CRC-validate a 32-byte raw `otadata` record.
    ///
    /// Returns `None` if the sector is erased (`0xFF`) or corrupt (invalid CRC or unknown state).
    pub fn decode(raw: &[u8; OTADATA_ENTRY_LEN]) -> Option<Self> {
        let ota_seq = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let state_raw = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let stored_crc = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);

        if ota_seq == UNINITIALIZED_SEQ || ota_seq == 0 {
            return None;
        }
        let ota_state = OtaStateValue::try_from(state_raw).ok()?;
        if esp_otadata_crc32(&ota_seq.to_le_bytes()) != stored_crc {
            return None;
        }
        Some(Self { ota_seq, ota_state })
    }

    /// Encode into the canonical 32-byte `esp_ota_select_entry_t` wire representation.
    pub fn encode(&self) -> [u8; OTADATA_ENTRY_LEN] {
        let mut out = [0xFFu8; OTADATA_ENTRY_LEN];
        out[0..4].copy_from_slice(&self.ota_seq.to_le_bytes());
        out[24..28].copy_from_slice(&(self.ota_state as u32).to_le_bytes());
        let crc = esp_otadata_crc32(&self.ota_seq.to_le_bytes());
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Returns the `OtaSlot` selected by this entry for a standard 2-slot (`ota_0`/`ota_1`) layout.
    pub const fn selected_slot(&self) -> OtaSlot {
        if ((self.ota_seq - 1) & 1) == 0 {
            OtaSlot::Slot0
        } else {
            OtaSlot::Slot1
        }
    }
}

/// Compute the exact CRC-32 used by ESP-IDF's `otadata` bootloader (`esp_rom_crc32_le(UINT32_MAX, data)`).
///
/// Matches `esp-bootloader-esp-idf`'s `ALGO_CRC32_NORMAL` (`init = 0`, `xorout = 0xFFFF_FFFF`,
/// reflected polynomial `0xEDB8_8320`) byte-for-byte.
pub fn esp_otadata_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Determine which sector (`0` or `1`) currently holds the highest valid `ota_seq`.
pub fn active_otadata_sector(
    entry0: Option<OtaSelectEntryRaw>,
    entry1: Option<OtaSelectEntryRaw>,
) -> Option<(u8, OtaSelectEntryRaw)> {
    match (entry0, entry1) {
        (Some(e0), Some(e1)) => {
            if e1.ota_seq > e0.ota_seq {
                Some((1, e1))
            } else {
                Some((0, e0))
            }
        }
        (Some(e0), None) => Some((0, e0)),
        (None, Some(e1)) => Some((1, e1)),
        (None, None) => None,
    }
}

/// Compute the `(target_sector_offset, next_entry)` to write atomically into `otadata` in order to
/// boot `target_slot` with `OtaStateValue::New` on the next reset.
///
/// Always targets the **inactive** `otadata` sector so power loss mid-erase/mid-write leaves the
/// previous valid sector completely intact, and always increments `ota_seq` strictly above the
/// highest existing valid sequence (correctly handling post-rollback re-flashes where the
/// previously highest entry was `Aborted` or `Invalid`).
pub fn compute_next_otadata_write(
    entry0: Option<OtaSelectEntryRaw>,
    entry1: Option<OtaSelectEntryRaw>,
    target_slot: OtaSlot,
) -> (u32, OtaSelectEntryRaw) {
    let (write_sector, max_seq) = match active_otadata_sector(entry0, entry1) {
        Some((0, e0)) => (OTADATA_SECTOR1_OFFSET, e0.ota_seq),
        Some((1, e1)) => (OTADATA_SECTOR0_OFFSET, e1.ota_seq),
        _ => (OTADATA_SECTOR0_OFFSET, 0),
    };

    // For a 2-slot A/B layout:
    //   slot 0 requires `(seq - 1) % 2 == 0` -> odd `seq` (1, 3, 5, ...)
    //   slot 1 requires `(seq - 1) % 2 == 1` -> even `seq` (2, 4, 6, ...)
    let candidate = max_seq.saturating_add(1);
    let want_odd = target_slot == OtaSlot::Slot0;
    let next_seq = if ((candidate & 1) == 1) == want_odd {
        candidate
    } else {
        candidate.saturating_add(1)
    };

    (
        write_sector,
        OtaSelectEntryRaw {
            ota_seq: next_seq,
            ota_state: OtaStateValue::New,
        },
    )
}
