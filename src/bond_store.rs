//! Persistent, power-loss-safe storage for up to 32 simultaneous BLE peer bonds.
//!
//! Bonds are stored inside the dedicated `bond_store` Flash partition (`0x3F0000`, 32 KB),
//! completely isolated from `ota_0`, `ota_1`, `otadata`, and `app_cfg` so pairing keys
//! survive reboots and all future OTA firmware updates.
//!
//! ## Atomic Dual-Bank Format
//!
//! The 32 KB `bond_store` partition is split into two 16 KB banks:
//! - **Bank A:** relative offset `0x0000..0x4000`
//! - **Bank B:** relative offset `0x4000..0x8000`
//!
//! Each write targets the *inactive* bank with an incremented monotonic `sequence` counter
//! and an IEEE 802.3 CRC-32 checksum over the header and `postcard`-encoded bond list.
//! If power is lost mid-erase or mid-write, the previously committed bank remains valid and
//! is recovered automatically on the next boot.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use heapless::Vec;
use trouble_host::prelude::{BondInformation, PacketPool, Stack};
use trouble_host::{Address, Controller, Identity};

use crate::partitions::{
    BOND_STORE_SIZE, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, MAX_BONDS, PartitionRegion,
    align_up_word,
};

/// 4-byte ASCII magic identifying a valid `bond_store` bank header (`"EBOT"`).
const BANK_MAGIC: [u8; 4] = *b"EBOT";
/// Current on-Flash record format version.
const BANK_VERSION: u16 = 1;
/// Size of the fixed bank header in bytes (`magic + version + count + sequence + payload_len + crc32`).
const HEADER_LEN: usize = 20;
/// Relative Flash offset of Bank A within `bond_store`.
const BANK_A_OFFSET: u32 = 0x0000;
/// Relative Flash offset of Bank B within `bond_store`.
const BANK_B_OFFSET: u32 = 0x4000;
/// Maximum serialized bank record size (header + payload), occupying one 4 KB erase sector.
const MAX_BANK_RECORD_LEN: usize = FLASH_SECTOR_SIZE;
/// Maximum postcard payload capacity inside a single bank record.
const MAX_PAYLOAD_LEN: usize = MAX_BANK_RECORD_LEN - HEADER_LEN;

/// Word-aligned 4 KB buffer so ESP32 Flash ROM operations avoid internal stack bounce buffers.
#[repr(C, align(4))]
struct AlignedSectorBuf {
    bytes: [u8; MAX_BANK_RECORD_LEN],
}

impl AlignedSectorBuf {
    const fn new_erased() -> Self {
        Self {
            bytes: [0xFF; MAX_BANK_RECORD_LEN],
        }
    }
}

/// Errors returned by [`BondStore`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BondStoreError<E> {
    /// Underlying SPI Flash read, write, or erase error.
    Flash(E),
    /// The bond store already holds [`MAX_BONDS`] (32) distinct peers.
    Full,
    /// Postcard serialization or deserialization failed.
    Codec,
    /// Partition region is smaller than required for dual-bank operation (32 KB).
    RegionTooSmall,
}

/// Outcome of [`BondStore::upsert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// A new peer bond was appended without modifying existing bonds.
    Appended,
    /// An existing bond matching the same peer identity was updated in place.
    Updated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bank {
    A,
    B,
}

impl Bank {
    const fn rel_offset(self) -> u32 {
        match self {
            Self::A => BANK_A_OFFSET,
            Self::B => BANK_B_OFFSET,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// Persistent manager for up to [`MAX_BONDS`] (32) BLE peer bonds in `bond_store`.
///
/// The in-memory cache stays synchronized with Flash so host-level peer authorization checks
/// are zero-I/O and deterministic.
pub struct BondStore {
    region: PartitionRegion,
    bonds: Vec<BondInformation, MAX_BONDS>,
    active_bank: Option<Bank>,
    sequence: u32,
}

impl BondStore {
    /// Create a new `BondStore` bound to the canonical `bond_store` partition region.
    pub const fn new(region: PartitionRegion) -> Self {
        Self {
            region,
            bonds: Vec::new(),
            active_bank: None,
            sequence: 0,
        }
    }

    /// Partition region managed by this store.
    pub const fn region(&self) -> PartitionRegion {
        self.region
    }

    /// Returns the slice of all currently persisted peer bonds.
    pub fn bonds(&self) -> &[BondInformation] {
        &self.bonds
    }

    /// Number of currently stored peer bonds (`0..=32`).
    pub fn len(&self) -> usize {
        self.bonds.len()
    }

    /// Returns `true` if no peer bonds are stored.
    pub fn is_empty(&self) -> bool {
        self.bonds.is_empty()
    }

    /// Returns `true` if all [`MAX_BONDS`] (32) slots are occupied.
    pub fn is_full(&self) -> bool {
        self.bonds.len() >= MAX_BONDS
    }

    /// Check whether a peer [`Identity`] matches any stored bond (host-level enforcement).
    pub fn contains_identity(&self, identity: &Identity) -> bool {
        self.bonds
            .iter()
            .any(|b| b.is_bonded && b.identity.match_identity(identity))
    }

    /// Check whether a peer [`Address`] matches any stored bond identity (including RPA via IRK).
    pub fn contains_address(&self, address: &Address) -> bool {
        self.bonds
            .iter()
            .any(|b| b.is_bonded && b.identity.match_address(address))
    }

    /// Load persisted bonds from Flash, selecting the newest CRC-valid bank.
    ///
    /// Returns the number of loaded peer bonds.
    pub fn load<F>(&mut self, flash: &mut F) -> Result<usize, BondStoreError<F::Error>>
    where
        F: ReadNorFlash,
    {
        if self.region.size < BOND_STORE_SIZE {
            return Err(BondStoreError::RegionTooSmall);
        }

        let bank_a = self.try_read_bank(flash, Bank::A)?;
        let bank_b = self.try_read_bank(flash, Bank::B)?;

        match (bank_a, bank_b) {
            (Some((seq_a, bonds_a)), Some((seq_b, bonds_b))) => {
                if seq_b.wrapping_sub(seq_a) < (u32::MAX / 2) && seq_b != seq_a {
                    self.active_bank = Some(Bank::B);
                    self.sequence = seq_b;
                    self.bonds = bonds_b;
                } else {
                    self.active_bank = Some(Bank::A);
                    self.sequence = seq_a;
                    self.bonds = bonds_a;
                }
            }
            (Some((seq_a, bonds_a)), None) => {
                self.active_bank = Some(Bank::A);
                self.sequence = seq_a;
                self.bonds = bonds_a;
            }
            (None, Some((seq_b, bonds_b))) => {
                self.active_bank = Some(Bank::B);
                self.sequence = seq_b;
                self.bonds = bonds_b;
            }
            (None, None) => {
                self.active_bank = None;
                self.sequence = 0;
                self.bonds.clear();
            }
        }

        Ok(self.bonds.len())
    }

    /// Append a new peer bond or update an existing matching peer in place, persisting atomically
    /// to Flash without overwriting any other stored peers.
    pub fn upsert<F>(
        &mut self,
        flash: &mut F,
        bond: BondInformation,
    ) -> Result<UpsertOutcome, BondStoreError<F::Error>>
    where
        F: NorFlash,
    {
        if self.region.size < BOND_STORE_SIZE {
            return Err(BondStoreError::RegionTooSmall);
        }

        let mut candidate = self.bonds.clone();
        let outcome = if let Some(existing) = candidate
            .iter_mut()
            .find(|b| b.identity.match_identity(&bond.identity))
        {
            *existing = bond;
            UpsertOutcome::Updated
        } else {
            if candidate.len() >= MAX_BONDS {
                return Err(BondStoreError::Full);
            }
            candidate.push(bond).map_err(|_| BondStoreError::Full)?;
            UpsertOutcome::Appended
        };

        self.commit_bonds(flash, candidate)?;
        Ok(outcome)
    }

    /// Remove a single peer bond matching `identity` and persist the updated table.
    ///
    /// Returns `Ok(true)` if a bond was removed, or `Ok(false)` if no matching bond existed.
    pub fn remove<F>(
        &mut self,
        flash: &mut F,
        identity: &Identity,
    ) -> Result<bool, BondStoreError<F::Error>>
    where
        F: NorFlash,
    {
        if self.region.size < BOND_STORE_SIZE {
            return Err(BondStoreError::RegionTooSmall);
        }

        let Some(pos) = self
            .bonds
            .iter()
            .position(|b| b.identity.match_identity(identity))
        else {
            return Ok(false);
        };

        let mut candidate = self.bonds.clone();
        candidate.swap_remove(pos);
        self.commit_bonds(flash, candidate)?;
        Ok(true)
    }

    /// Erase all stored bonds from both Flash banks and clear the in-memory table.
    ///
    /// Triggered by a very long press (`>= 10 s`) on the `BOOT` button.
    pub fn erase_all<F>(&mut self, flash: &mut F) -> Result<(), BondStoreError<F::Error>>
    where
        F: NorFlash,
    {
        if self.region.size < BOND_STORE_SIZE {
            return Err(BondStoreError::RegionTooSmall);
        }

        let bank_a_addr = self.region.offset + BANK_A_OFFSET;
        let bank_b_addr = self.region.offset + BANK_B_OFFSET;
        flash
            .erase(bank_a_addr, bank_a_addr + FLASH_SECTOR_SIZE_U32)
            .map_err(BondStoreError::Flash)?;
        flash
            .erase(bank_b_addr, bank_b_addr + FLASH_SECTOR_SIZE_U32)
            .map_err(BondStoreError::Flash)?;

        self.bonds.clear();
        self.active_bank = None;
        self.sequence = 0;
        Ok(())
    }

    /// Populate the `trouble-host` security manager with all bonds currently held in this store.
    pub fn sync_to_stack<C, P>(&self, stack: &Stack<'_, C, P>) -> usize
    where
        C: Controller,
        P: PacketPool,
    {
        let mut loaded = 0;
        for bond in &self.bonds {
            if stack.add_bond_information(bond.clone()).is_ok() {
                loaded += 1;
            }
        }
        loaded
    }

    /// Remove all bonds from the `trouble-host` security manager (paired with [`Self::erase_all`]).
    pub fn clear_stack_bonds<C, P>(stack: &Stack<'_, C, P>)
    where
        C: Controller,
        P: PacketPool,
    {
        let mut identities: Vec<Identity, MAX_BONDS> = Vec::new();
        stack.with_bond_information(|bonds| {
            for bond in bonds {
                let _ = identities.push(bond.identity);
            }
        });
        for id in identities {
            let _ = stack.remove_bond_information(id);
        }
    }

    fn commit_bonds<F>(
        &mut self,
        flash: &mut F,
        candidate: Vec<BondInformation, MAX_BONDS>,
    ) -> Result<(), BondStoreError<F::Error>>
    where
        F: NorFlash,
    {
        let target_bank = match self.active_bank {
            Some(bank) => bank.other(),
            None => Bank::A,
        };
        let next_seq = self.sequence.wrapping_add(1).max(1);

        let mut buf = AlignedSectorBuf::new_erased();
        let payload_len = {
            let payload_slice = postcard::to_slice(&candidate, &mut buf.bytes[HEADER_LEN..])
                .map_err(|_| BondStoreError::Codec)?;
            payload_slice.len()
        };

        if payload_len > MAX_PAYLOAD_LEN {
            return Err(BondStoreError::Codec);
        }

        // Populate header fields (bytes 0..16), then compute CRC-32 over header[0..16] + payload.
        buf.bytes[0..4].copy_from_slice(&BANK_MAGIC);
        buf.bytes[4..6].copy_from_slice(&BANK_VERSION.to_le_bytes());
        buf.bytes[6..8].copy_from_slice(&(candidate.len() as u16).to_le_bytes());
        buf.bytes[8..12].copy_from_slice(&next_seq.to_le_bytes());
        buf.bytes[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());

        let crc = crc32_two(&buf.bytes[0..16], &buf.bytes[HEADER_LEN..HEADER_LEN + payload_len]);
        buf.bytes[16..20].copy_from_slice(&crc.to_le_bytes());

        let write_len = align_up_word(HEADER_LEN + payload_len);
        let bank_addr = self.region.offset + target_bank.rel_offset();

        flash
            .erase(bank_addr, bank_addr + FLASH_SECTOR_SIZE_U32)
            .map_err(BondStoreError::Flash)?;
        flash
            .write(bank_addr, &buf.bytes[..write_len])
            .map_err(BondStoreError::Flash)?;

        self.bonds = candidate;
        self.active_bank = Some(target_bank);
        self.sequence = next_seq;
        Ok(())
    }

    fn try_read_bank<F>(
        &self,
        flash: &mut F,
        bank: Bank,
    ) -> Result<Option<(u32, Vec<BondInformation, MAX_BONDS>)>, BondStoreError<F::Error>>
    where
        F: ReadNorFlash,
    {
        let bank_addr = self.region.offset + bank.rel_offset();
        let mut buf = AlignedSectorBuf::new_erased();

        // Read header first (20 bytes, word-aligned).
        flash
            .read(bank_addr, &mut buf.bytes[..HEADER_LEN])
            .map_err(BondStoreError::Flash)?;

        if buf.bytes[0..4] != BANK_MAGIC {
            return Ok(None);
        }
        let version = u16::from_le_bytes([buf.bytes[4], buf.bytes[5]]);
        if version != BANK_VERSION {
            return Ok(None);
        }
        let expected_count = u16::from_le_bytes([buf.bytes[6], buf.bytes[7]]) as usize;
        if expected_count > MAX_BONDS {
            return Ok(None);
        }
        let sequence = u32::from_le_bytes([buf.bytes[8], buf.bytes[9], buf.bytes[10], buf.bytes[11]]);
        if sequence == 0 {
            return Ok(None);
        }
        let payload_len =
            u32::from_le_bytes([buf.bytes[12], buf.bytes[13], buf.bytes[14], buf.bytes[15]])
                as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Ok(None);
        }
        let stored_crc =
            u32::from_le_bytes([buf.bytes[16], buf.bytes[17], buf.bytes[18], buf.bytes[19]]);

        let read_len = align_up_word(payload_len);
        if read_len > 0 {
            flash
                .read(
                    bank_addr + HEADER_LEN as u32,
                    &mut buf.bytes[HEADER_LEN..HEADER_LEN + read_len],
                )
                .map_err(BondStoreError::Flash)?;
        }

        let computed_crc =
            crc32_two(&buf.bytes[0..16], &buf.bytes[HEADER_LEN..HEADER_LEN + payload_len]);
        if computed_crc != stored_crc {
            return Ok(None);
        }

        let Ok(bonds) = postcard::from_bytes::<Vec<BondInformation, MAX_BONDS>>(
            &buf.bytes[HEADER_LEN..HEADER_LEN + payload_len],
        ) else {
            return Ok(None);
        };

        if bonds.len() != expected_count {
            return Ok(None);
        }

        Ok(Some((sequence, bonds)))
    }
}

/// Standard IEEE 802.3 CRC-32 computed across two contiguous slices without lookup tables
/// (minimizes `.rodata` footprint in `ble-ota-bootstrap`).
pub(crate) fn crc32_two(first: &[u8], second: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in first.iter().chain(second.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
