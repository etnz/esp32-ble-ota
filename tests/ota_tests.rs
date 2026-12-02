//! Host-side unit and integration tests for `esp32-ble-ota`.
//!
//! Runs natively on the host target (`cargo test`) against a realistic 4 MB in-memory SPI NOR
//! Flash simulator enforcing physical 4 KB sector erasures, 4-byte word-aligned writes, and
//! NOR bit-clearing semantics (`1 -> 0` only without erase).

use embassy_futures::block_on;
use embassy_time::{Duration, Instant};
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use sha2::{Digest, Sha256};
use trouble_host::prelude::{
    AddrKind, Address, BdAddr, BondInformation, Identity, IdentityResolvingKey, LongTermKey,
    SecurityLevel,
};

use esp32_ble_ota::bond_store::{BondStore, BondStoreError, UpsertOutcome};
use esp32_ble_ota::gatt::BootstrapAdvertisement;
use esp32_ble_ota::ota_engine::{OtaEngine, OtaEngineConfig, OtaFlashBackend};
use esp32_ble_ota::pairing::{PairingAction, PairingConfig, PairingController, PeerAuthorization};
use esp32_ble_ota::partitions::{
    APP_CFG_OFFSET, APP_CFG_SIZE, BOND_STORE_OFFSET, BOND_STORE_SIZE, BOOTLOADER_MAX_SIZE,
    BOOTLOADER_OFFSET, FLASH_MIN_CAPACITY, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32, MAX_BONDS,
    OTA_0_OFFSET, OTA_1_OFFSET, OTA_SLOT_SIZE, OTADATA_OFFSET, OTADATA_SIZE, OtaSlot,
    PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE, PartitionRegion, REGION_APP_CFG,
    REGION_BOND_STORE, REGION_OTA_0, REGION_OTA_1, REGION_OTADATA,
};
use esp32_ble_ota::protocol::{
    BOOTSTRAP_DEVICE_NAME, ControlCommand, ControlNotification, DeviceInfo, MAX_NOTIFICATION_LEN,
    OtaErrorCode, PROTOCOL_VERSION, WINDOW_SIZE,
};
use esp32_ble_ota::state::{OtaState, OtaStateChannel};
use esp32_ble_ota::uuids::{
    OTA_CONTROL_POINT_UUID_BYTES, OTA_CONTROL_POINT_UUID_STR, OTA_DATA_UUID_BYTES,
    OTA_DATA_UUID_STR, OTA_DEVICE_INFO_UUID_BYTES, OTA_DEVICE_INFO_UUID_STR,
    OTA_FIRMWARE_IDENTITY_UUID_BYTES, OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_SERVICE_UUID_BYTES,
    OTA_SERVICE_UUID_STR,
};

// ---------------------------------------------------------------------------
// Realistic 4 MB SPI NOR Flash Simulator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockFlashError {
    NotAligned,
    OutOfBounds,
    NotErased,
    InjectedFailure,
}

impl NorFlashError for MockFlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Self::NotAligned => NorFlashErrorKind::NotAligned,
            Self::OutOfBounds => NorFlashErrorKind::OutOfBounds,
            Self::NotErased | Self::InjectedFailure => NorFlashErrorKind::Other,
        }
    }
}

struct MockNorFlash {
    mem: Vec<u8>,
    erase_count: usize,
    write_count: usize,
    fail_on_write: Option<usize>,
}

impl MockNorFlash {
    fn new_4mb() -> Self {
        Self {
            mem: vec![0xFF; FLASH_MIN_CAPACITY as usize],
            erase_count: 0,
            write_count: 0,
            fail_on_write: None,
        }
    }

    fn seed_canary(&mut self, region: PartitionRegion, pattern: u8) {
        let start = region.offset as usize;
        let end = region.end() as usize;
        for b in &mut self.mem[start..end] {
            *b = pattern;
        }
    }

    fn verify_canary(&self, region: PartitionRegion, pattern: u8) {
        let start = region.offset as usize;
        let end = region.end() as usize;
        assert!(
            self.mem[start..end].iter().all(|&b| b == pattern),
            "Protected region {region:?} was modified!"
        );
    }
}

impl ErrorType for MockNorFlash {
    type Error = MockFlashError;
}

impl ReadNorFlash for MockNorFlash {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(MockFlashError::OutOfBounds)?;
        if end > self.mem.len() {
            return Err(MockFlashError::OutOfBounds);
        }
        bytes.copy_from_slice(&self.mem[start..end]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.mem.len()
    }
}

impl NorFlash for MockNorFlash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = FLASH_SECTOR_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        if from % FLASH_SECTOR_SIZE_U32 != 0 || to % FLASH_SECTOR_SIZE_U32 != 0 || from > to {
            return Err(MockFlashError::NotAligned);
        }
        let start = from as usize;
        let end = to as usize;
        if end > self.mem.len() {
            return Err(MockFlashError::OutOfBounds);
        }
        for b in &mut self.mem[start..end] {
            *b = 0xFF;
        }
        self.erase_count += (end - start) / FLASH_SECTOR_SIZE;
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        if offset % 4 != 0 || bytes.len() % 4 != 0 {
            return Err(MockFlashError::NotAligned);
        }
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(MockFlashError::OutOfBounds)?;
        if end > self.mem.len() {
            return Err(MockFlashError::OutOfBounds);
        }
        self.write_count += 1;
        if self.fail_on_write == Some(self.write_count) {
            return Err(MockFlashError::InjectedFailure);
        }
        // NOR Flash physics: bits may only transition 1 -> 0 without erasing.
        for (dst, &src) in self.mem[start..end].iter_mut().zip(bytes.iter()) {
            if (*dst & src) != src {
                return Err(MockFlashError::NotErased);
            }
            *dst &= src;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Mock A/B OTA Backend backed by MockNorFlash
// ---------------------------------------------------------------------------

struct MockOtaBackend {
    flash: MockNorFlash,
    active_slot: OtaSlot,
    selected_next_slot: OtaSlot,
    otadata_commits: usize,
}

impl MockOtaBackend {
    fn new(active_slot: OtaSlot) -> Self {
        let mut flash = MockNorFlash::new_4mb();
        // Seed protected regions with known canaries so tests prove OTA never touches them.
        flash.seed_canary(REGION_BOND_STORE, 0xA5);
        flash.seed_canary(REGION_APP_CFG, 0x5A);
        Self {
            flash,
            active_slot,
            selected_next_slot: active_slot,
            otadata_commits: 0,
        }
    }
}

impl OtaFlashBackend for MockOtaBackend {
    type Error = MockFlashError;

    fn active_slot(&mut self) -> Result<OtaSlot, Self::Error> {
        Ok(self.active_slot)
    }

    fn slot_capacity(&self, slot: OtaSlot) -> u32 {
        slot.canonical_size()
    }

    async fn erase_slot(&mut self, slot: OtaSlot, size: u32) -> Result<(), Self::Error> {
        let region = slot.canonical_region();
        let aligned = esp32_ble_ota::partitions::align_up_sector(size);
        if !region.contains_range(0, aligned) {
            return Err(MockFlashError::OutOfBounds);
        }
        self.flash.erase(region.offset, region.offset + aligned)
    }

    async fn write_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        data: &[u8],
    ) -> Result<(), Self::Error> {
        let region = slot.canonical_region();
        if !region.contains_range(offset, data.len() as u32) {
            return Err(MockFlashError::OutOfBounds);
        }
        self.flash.write(region.offset + offset, data)
    }

    async fn read_slot(
        &mut self,
        slot: OtaSlot,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), Self::Error> {
        let region = slot.canonical_region();
        if !region.contains_range(offset, buf.len() as u32) {
            return Err(MockFlashError::OutOfBounds);
        }
        self.flash.read(region.offset + offset, buf)
    }

    async fn activate_slot(&mut self, slot: OtaSlot) -> Result<(), Self::Error> {
        self.selected_next_slot = slot;
        self.otadata_commits += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_uuid_le(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    assert_eq!(hex.len(), 32);
    let mut be = [0u8; 16];
    for i in 0..16 {
        be[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    // Check RFC 4122 version 4 and variant 10xx.
    assert_eq!(be[6] >> 4, 4, "UUID {s} is not version 4");
    assert_eq!(be[8] >> 6, 0b10, "UUID {s} does not have RFC 4122 variant");
    be.reverse();
    be
}

fn make_firmware(len: usize, seed: u8) -> (Vec<u8>, [u8; 32]) {
    let mut data = Vec::with_capacity(len);
    let mut state: u32 = u32::from(seed).wrapping_mul(0x9E37_79B1) ^ 0xA5A5_5A5A;
    for i in 0..len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        data.push(((state >> 24) as u8) ^ (i as u8));
    }
    let digest: [u8; 32] = Sha256::digest(&data).into();
    (data, digest)
}

fn make_bond(index: u8) -> BondInformation {
    let addr = Address::new(
        AddrKind::RANDOM,
        BdAddr::new([
            index,
            index.wrapping_add(1),
            0x22,
            0x33,
            0x44,
            0xC0 | (index & 0x3F),
        ]),
    );
    let irk = IdentityResolvingKey::new(u128::from_le_bytes([index.wrapping_add(0x10); 16]));
    let ltk = LongTermKey::new(u128::from_le_bytes([index.wrapping_add(0x80); 16]));
    BondInformation::new(Identity { addr, irk }, ltk, SecurityLevel::Encrypted, true)
}

fn encode_cmd(cmd: ControlCommand) -> Vec<u8> {
    let mut buf = [0u8; 40];
    let len = cmd.encode(&mut buf).unwrap();
    buf[..len].to_vec()
}

// ---------------------------------------------------------------------------
// 1. UUID & Partition Layout & Bootstrap Advertising Invariants
// ---------------------------------------------------------------------------

#[test]
fn uuids_are_valid_distinct_v4_and_match_le_bytes() {
    let pairs = [
        (OTA_SERVICE_UUID_STR, OTA_SERVICE_UUID_BYTES),
        (OTA_CONTROL_POINT_UUID_STR, OTA_CONTROL_POINT_UUID_BYTES),
        (OTA_DATA_UUID_STR, OTA_DATA_UUID_BYTES),
        (OTA_DEVICE_INFO_UUID_STR, OTA_DEVICE_INFO_UUID_BYTES),
        (OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_FIRMWARE_IDENTITY_UUID_BYTES),
    ];

    for (s, bytes) in pairs {
        assert_eq!(parse_uuid_le(s), bytes, "LE mismatch for UUID {s}");
    }
    for i in 0..pairs.len() {
        for j in (i + 1)..pairs.len() {
            assert_ne!(pairs[i].1, pairs[j].1, "Duplicate UUID generated!");
        }
    }
}

#[test]
fn partition_layout_invariants_and_csv_consistency() {
    let regions = [
        PartitionRegion::new(BOOTLOADER_OFFSET, BOOTLOADER_MAX_SIZE),
        PartitionRegion::new(PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE),
        REGION_OTADATA,
        REGION_OTA_0,
        REGION_OTA_1,
        REGION_BOND_STORE,
        REGION_APP_CFG,
    ];

    for r in regions {
        assert!(r.is_sector_aligned(), "Region {r:?} not 4 KB aligned");
        assert!(r.end() <= FLASH_MIN_CAPACITY, "Region {r:?} exceeds 4 MB");
    }

    // No overlaps between any two regions.
    for i in 0..regions.len() {
        for j in (i + 1)..regions.len() {
            assert!(
                !regions[i].overlaps(&regions[j]),
                "Regions overlap: {:?} and {:?}",
                regions[i],
                regions[j]
            );
        }
    }

    // Symmetric A/B slots, 64 KB MMU aligned.
    assert_eq!(REGION_OTA_0.size, REGION_OTA_1.size);
    assert!(REGION_OTA_0.is_mmu_aligned());
    assert!(REGION_OTA_1.is_mmu_aligned());
    assert!(REGION_APP_CFG.size >= FLASH_SECTOR_SIZE_U32);
    assert_eq!(MAX_BONDS, 32);

    // Parse partitions.csv and ensure exact 1:1 agreement with Rust constants.
    let csv = include_str!("../partitions.csv");
    let mut parsed = Vec::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(|c| c.trim()).collect();
        let name = cols[0];
        let offset = u32::from_str_radix(cols[3].trim_start_matches("0x"), 16).unwrap();
        let size = u32::from_str_radix(cols[4].trim_start_matches("0x"), 16).unwrap();
        parsed.push((name, offset, size));
    }

    assert_eq!(
        parsed,
        vec![
            ("otadata", OTADATA_OFFSET, OTADATA_SIZE),
            ("ota_0", OTA_0_OFFSET, OTA_SLOT_SIZE),
            ("ota_1", OTA_1_OFFSET, OTA_SLOT_SIZE),
            ("bond_store", BOND_STORE_OFFSET, BOND_STORE_SIZE),
            ("app_cfg", APP_CFG_OFFSET, APP_CFG_SIZE),
        ]
    );
}

#[test]
fn bootstrap_advertisement_has_only_ota_service_and_no_bthome() {
    let adv = BootstrapAdvertisement::build().expect("bootstrap adv fits 31 bytes");
    assert!(adv.adv_len <= 31);
    assert!(adv.scan_len <= 31);

    let adv_bytes = &adv.adv_data[..adv.adv_len];
    let scan_bytes = &adv.scan_data[..adv.scan_len];

    // Expected ADV_IND: [0x02, 0x01, 0x06] + [0x11, 0x07, OTA_SERVICE_UUID_BYTES...]
    assert_eq!(&adv_bytes[0..3], &[0x02, 0x01, 0x06]);
    assert_eq!(&adv_bytes[3..5], &[17, 0x07]);
    assert_eq!(&adv_bytes[5..21], &OTA_SERVICE_UUID_BYTES);
    assert_eq!(adv.adv_len, 21);

    // Expected SCAN_RSP: [14, 0x09, b"ESP32-BLE-OTA"...]
    assert_eq!(scan_bytes[0] as usize, 1 + BOOTSTRAP_DEVICE_NAME.len());
    assert_eq!(scan_bytes[1], 0x09);
    assert_eq!(&scan_bytes[2..], BOOTSTRAP_DEVICE_NAME.as_bytes());

    // Confirm zero Service Data AD structures (no 0x16 / BTHome 0xFCD2 payload).
    assert!(!adv_bytes.windows(2).any(|w| w == [0xD2, 0xFC]));
    assert!(!scan_bytes.windows(2).any(|w| w == [0xD2, 0xFC]));
}

// ---------------------------------------------------------------------------
// 2. Wire Protocol Codec Tests
// ---------------------------------------------------------------------------

#[test]
fn wire_protocol_round_trips_and_rejects_malformed_frames() {
    let digest = [0x42u8; 32];
    let start = ControlCommand::Start {
        image_size: 0x0012_3456,
        sha256: digest,
    };
    let encoded = encode_cmd(start);
    assert_eq!(encoded.len(), 37);
    assert_eq!(encoded[0], 0x01);
    assert_eq!(&encoded[1..5], &[0x56, 0x34, 0x12, 0x00]); // LE
    assert_eq!(ControlCommand::decode(&encoded), Ok(start));

    assert_eq!(
        ControlCommand::decode(&encode_cmd(ControlCommand::Commit)),
        Ok(ControlCommand::Commit)
    );
    assert_eq!(
        ControlCommand::decode(&encode_cmd(ControlCommand::Abort)),
        Ok(ControlCommand::Abort)
    );

    // Malformed payloads
    assert_eq!(ControlCommand::decode(&[]), Err(OtaErrorCode::InvalidCommand));
    assert_eq!(
        ControlCommand::decode(&[0x99]),
        Err(OtaErrorCode::InvalidCommand)
    );
    assert_eq!(
        ControlCommand::decode(&encoded[..36]),
        Err(OtaErrorCode::InvalidCommand)
    );
    assert_eq!(
        ControlCommand::decode(&[0x02, 0x00]),
        Err(OtaErrorCode::InvalidCommand)
    );

    // Notifications
    let notifications = [
        (ControlNotification::Ready, vec![0x81]),
        (
            ControlNotification::ChunkAck {
                bytes_written: 0x0000_2000,
            },
            vec![0x82, 0x00, 0x20, 0x00, 0x00],
        ),
        (ControlNotification::CommitOk, vec![0x83]),
        (
            ControlNotification::Error(OtaErrorCode::HashMismatch),
            vec![0xFF, 0x06],
        ),
    ];
    for (ntf, expected) in notifications {
        let mut buf = [0u8; MAX_NOTIFICATION_LEN];
        let len = ntf.encode(&mut buf);
        assert_eq!(&buf[..len], expected.as_slice());
        assert_eq!(ControlNotification::decode(&buf[..len]), Ok(ntf));
    }

    // Device Info (6 bytes LE)
    let info = DeviceInfo::new(OtaSlot::Slot1, OTA_SLOT_SIZE);
    let raw = info.encode();
    assert_eq!(raw[0], PROTOCOL_VERSION);
    assert_eq!(raw[1], 1);
    assert_eq!(&raw[2..6], &OTA_SLOT_SIZE.to_le_bytes());
    assert_eq!(DeviceInfo::decode(&raw), Ok(info));
}

// ---------------------------------------------------------------------------
// 3. Windowed OTA Transfer & Verification Engine Tests
// ---------------------------------------------------------------------------

#[test]
fn ota_happy_path_slot0_to_slot1_exact_4kb_windows() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let backend = MockOtaBackend::new(OtaSlot::Slot0);
        let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
        let now = Instant::from_secs(10);

        let info = engine.device_info().unwrap();
        assert_eq!(info.active_slot, OtaSlot::Slot0);
        assert_eq!(info.max_slot_size, OTA_SLOT_SIZE);

        // 16 KB firmware image (4 exact 4 KB windows), streamed in 244-byte chunks (ATT_MTU = 247).
        let (fw, digest) = make_firmware(4 * WINDOW_SIZE, 0x11);
        let start_cmd = encode_cmd(ControlCommand::Start {
            image_size: fw.len() as u32,
            sha256: digest,
        });

        let start_out = engine.handle_control_write(&start_cmd, now, &state_ch).await;
        assert_eq!(start_out.notification, ControlNotification::Ready);
        assert!(!start_out.should_reboot);
        assert_eq!(state_ch.get(), OtaState::Transferring);

        let mut acks = Vec::new();
        for window in fw.chunks(WINDOW_SIZE) {
            for packet in window.chunks(244) {
                if let Some(ntf) = engine.handle_data_write(packet, now, &state_ch).await {
                    acks.push(ntf);
                }
            }
        }

        assert_eq!(
            acks,
            vec![
                ControlNotification::ChunkAck { bytes_written: 4096 },
                ControlNotification::ChunkAck { bytes_written: 8192 },
                ControlNotification::ChunkAck { bytes_written: 12288 },
                ControlNotification::ChunkAck { bytes_written: 16384 },
            ]
        );

        let commit_out = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
            .await;
        assert_eq!(commit_out.notification, ControlNotification::CommitOk);
        assert!(commit_out.should_reboot);
        assert_eq!(state_ch.get(), OtaState::Rebooting);

        // Verify otadata selected Slot1 and written image matches byte-for-byte in ota_1.
        let b = engine.backend();
        assert_eq!(b.selected_next_slot, OtaSlot::Slot1);
        assert_eq!(b.otadata_commits, 1);
        let slot1_start = OTA_1_OFFSET as usize;
        assert_eq!(&b.flash.mem[slot1_start..slot1_start + fw.len()], fw.as_slice());

        // Protected partitions untouched.
        b.flash.verify_canary(REGION_BOND_STORE, 0xA5);
        b.flash.verify_canary(REGION_APP_CFG, 0x5A);
    });
}

#[test]
fn ota_happy_path_slot1_to_slot0_partial_unaligned_final_window_mtu512() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let backend = MockOtaBackend::new(OtaSlot::Slot1);
        let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
        let now = Instant::from_secs(20);

        // 10,003 bytes: 2 full 4 KB windows + 1,811-byte partial final window (not 4-byte aligned!).
        // Streamed in 509-byte chunks (ATT_MTU = 512).
        let (fw, digest) = make_firmware(10_003, 0x77);
        let start_cmd = encode_cmd(ControlCommand::Start {
            image_size: fw.len() as u32,
            sha256: digest,
        });

        let out = engine.handle_control_write(&start_cmd, now, &state_ch).await;
        assert_eq!(out.notification, ControlNotification::Ready);

        let mut acks = Vec::new();
        for window in fw.chunks(WINDOW_SIZE) {
            for packet in window.chunks(509) {
                if let Some(ntf) = engine.handle_data_write(packet, now, &state_ch).await {
                    acks.push(ntf);
                }
            }
        }
        assert_eq!(
            acks,
            vec![
                ControlNotification::ChunkAck { bytes_written: 4096 },
                ControlNotification::ChunkAck { bytes_written: 8192 },
                ControlNotification::ChunkAck { bytes_written: 10003 },
            ]
        );

        let commit = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
            .await;
        assert_eq!(commit.notification, ControlNotification::CommitOk);
        assert!(commit.should_reboot);

        let b = engine.backend();
        assert_eq!(b.selected_next_slot, OtaSlot::Slot0);
        let slot0_start = OTA_0_OFFSET as usize;
        assert_eq!(&b.flash.mem[slot0_start..slot0_start + fw.len()], fw.as_slice());
        // Tail padding byte (10003 -> 10004) should remain 0xFF.
        assert_eq!(b.flash.mem[slot0_start + fw.len()], 0xFF);
        b.flash.verify_canary(REGION_BOND_STORE, 0xA5);
        b.flash.verify_canary(REGION_APP_CFG, 0x5A);
    });
}

#[test]
fn ota_rejects_sha256_mismatch_and_preserves_otadata() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let backend = MockOtaBackend::new(OtaSlot::Slot0);
        let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
        let now = Instant::from_secs(1);

        let (fw, mut wrong_digest) = make_firmware(5000, 0x33);
        wrong_digest[0] ^= 0xFF;

        let out = engine
            .handle_control_write(
                &encode_cmd(ControlCommand::Start {
                    image_size: fw.len() as u32,
                    sha256: wrong_digest,
                }),
                now,
                &state_ch,
            )
            .await;
        assert_eq!(out.notification, ControlNotification::Ready);

        for window in fw.chunks(WINDOW_SIZE) {
            let ntf = engine.handle_data_write(window, now, &state_ch).await;
            assert!(matches!(ntf, Some(ControlNotification::ChunkAck { .. })));
        }

        let commit = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
            .await;
        assert_eq!(
            commit.notification,
            ControlNotification::Error(OtaErrorCode::HashMismatch)
        );
        assert!(!commit.should_reboot);
        assert_eq!(state_ch.get(), OtaState::Idle);
        assert_eq!(engine.backend().otadata_commits, 0);
        assert_eq!(engine.backend().selected_next_slot, OtaSlot::Slot0);
    });
}

#[test]
fn ota_error_paths_size_abort_timeout_overflow_incomplete_flash_fault() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let mut engine = OtaEngine::new(
            MockOtaBackend::new(OtaSlot::Slot0),
            OtaEngineConfig {
                transfer_timeout: Duration::from_secs(10),
                erase_full_slot: false,
            },
        );
        let t0 = Instant::from_secs(100);

        // Zero size rejected.
        let r = engine
            .handle_control_write(
                &encode_cmd(ControlCommand::Start {
                    image_size: 0,
                    sha256: [0; 32],
                }),
                t0,
                &state_ch,
            )
            .await;
        assert_eq!(r.notification, ControlNotification::Error(OtaErrorCode::InvalidImageSize));
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Oversized image rejected.
        let r = engine
            .handle_control_write(
                &encode_cmd(ControlCommand::Start {
                    image_size: OTA_SLOT_SIZE + 1,
                    sha256: [0; 32],
                }),
                t0,
                &state_ch,
            )
            .await;
        assert_eq!(r.notification, ControlNotification::Error(OtaErrorCode::ImageTooLarge));
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Data while Idle rejected.
        assert_eq!(
            engine.handle_data_write(&[1, 2, 3], t0, &state_ch).await,
            Some(ControlNotification::Error(OtaErrorCode::InvalidState))
        );

        // Start valid session, then ABORT mid-window.
        let (fw, digest) = make_firmware(8192, 0x55);
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready
        );
        assert_eq!(engine.handle_data_write(&fw[..500], t0, &state_ch).await, None);
        let abort_out = engine
            .handle_control_write(&encode_cmd(ControlCommand::Abort), t0, &state_ch)
            .await;
        assert_eq!(
            abort_out.notification,
            ControlNotification::Error(OtaErrorCode::Aborted)
        );
        assert_eq!(state_ch.get(), OtaState::Idle);
        assert_eq!(engine.backend().otadata_commits, 0);

        // Start again, send partial data, attempt premature COMMIT -> IncompleteImage.
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready
        );
        assert_eq!(
            engine.handle_data_write(&fw[..4096], t0, &state_ch).await,
            Some(ControlNotification::ChunkAck { bytes_written: 4096 })
        );
        let commit_early = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), t0, &state_ch)
            .await;
        assert_eq!(
            commit_early.notification,
            ControlNotification::Error(OtaErrorCode::IncompleteImage)
        );
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Start again and trigger WindowOverflow (4097 bytes without flush).
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready
        );
        assert_eq!(engine.handle_data_write(&fw[..4000], t0, &state_ch).await, None);
        assert_eq!(
            engine.handle_data_write(&fw[4000..4200], t0, &state_ch).await,
            Some(ControlNotification::Error(OtaErrorCode::WindowOverflow))
        );
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Start again and trigger inactivity timeout.
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready
        );
        assert_eq!(engine.check_timeout(t0 + Duration::from_secs(9), &state_ch), None);
        assert_eq!(
            engine.check_timeout(t0 + Duration::from_secs(10), &state_ch),
            Some(ControlNotification::Error(OtaErrorCode::Timeout))
        );
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Start again and inject a Flash write error on the next Flash write.
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready
        );
        let next_write = engine.backend().flash.write_count + 1;
        engine.backend_mut().flash.fail_on_write = Some(next_write);
        assert_eq!(
            engine.handle_data_write(&fw[..4096], t0, &state_ch).await,
            Some(ControlNotification::Error(OtaErrorCode::FlashError))
        );
        assert_eq!(state_ch.get(), OtaState::Idle);
        assert_eq!(engine.backend().otadata_commits, 0);
    });
}

// ---------------------------------------------------------------------------
// 4. Persistent 32-Peer BondStore Tests
// ---------------------------------------------------------------------------

#[test]
fn bond_store_persists_32_peers_and_recovers_from_torn_bank_write() {
    let mut flash = MockNorFlash::new_4mb();
    flash.seed_canary(REGION_APP_CFG, 0xCC);
    flash.seed_canary(REGION_OTA_0, 0xEE);

    let mut store = BondStore::new(REGION_BOND_STORE);
    assert_eq!(store.load(&mut flash), Ok(0));
    assert!(store.is_empty());

    // Append all 32 distinct peers sequentially without evicting any existing peer.
    let mut expected = Vec::new();
    for i in 0..(MAX_BONDS as u8) {
        let bond = make_bond(i);
        assert_eq!(
            store.upsert(&mut flash, bond.clone()),
            Ok(UpsertOutcome::Appended)
        );
        expected.push(bond);
        assert_eq!(store.len(), (i as usize) + 1);
    }
    assert!(store.is_full());

    // 33rd distinct peer must return BondStoreError::Full without corrupting existing 32 bonds.
    let peer_33 = make_bond(99);
    assert_eq!(
        store.upsert(&mut flash, peer_33),
        Err(BondStoreError::Full)
    );
    assert_eq!(store.len(), MAX_BONDS);

    // Updating an existing peer updates in place while keeping count == 32.
    let mut updated_peer_5 = make_bond(5);
    updated_peer_5.ltk = LongTermKey::new(0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0);
    assert_eq!(
        store.upsert(&mut flash, updated_peer_5.clone()),
        Ok(UpsertOutcome::Updated)
    );
    expected[5] = updated_peer_5;
    assert_eq!(store.len(), MAX_BONDS);

    // Simulate reboot: fresh BondStore instance reloads all 32 peers from Flash.
    let mut reloaded = BondStore::new(REGION_BOND_STORE);
    assert_eq!(reloaded.load(&mut flash), Ok(MAX_BONDS));
    for bond in &expected {
        assert!(reloaded.contains_identity(&bond.identity));
        let found = reloaded
            .bonds()
            .iter()
            .find(|b| b.identity.match_identity(&bond.identity))
            .expect("missing persisted bond");
        assert_eq!(found, bond);
    }

    // Verify BondStore never touched app_cfg or ota_0.
    flash.verify_canary(REGION_APP_CFG, 0xCC);
    flash.verify_canary(REGION_OTA_0, 0xEE);

    // Simulate torn/corrupted newest bank (Bank A vs Bank B):
    // Remove peer 0 (writes to the currently inactive bank), then corrupt that bank's payload.
    assert_eq!(reloaded.remove(&mut flash, &expected[0].identity), Ok(true));
    assert_eq!(reloaded.len(), MAX_BONDS - 1);

    // Sequence after 32 appends + 1 update + 1 remove = 34 (even -> Bank B at +0x4000).
    // Corrupt Bank B header/payload bytes to simulate power loss mid-write.
    let bank_b_start = (BOND_STORE_OFFSET + 0x4000) as usize;
    flash.mem[bank_b_start + 24] ^= 0xFF;

    // Reloading must detect the CRC mismatch on Bank B and fall back cleanly to Bank A (all 32 peers)!
    let mut recovered = BondStore::new(REGION_BOND_STORE);
    assert_eq!(recovered.load(&mut flash), Ok(MAX_BONDS));

    // Bond reset (>= 10 s BOOT hold) wipes all bonds from Flash and RAM.
    assert_eq!(recovered.erase_all(&mut flash), Ok(()));
    assert!(recovered.is_empty());

    let mut after_reset = BondStore::new(REGION_BOND_STORE);
    assert_eq!(after_reset.load(&mut flash), Ok(0));
}

// ---------------------------------------------------------------------------
// 5. Physical BOOT Button Pairing State Machine Tests
// ---------------------------------------------------------------------------

#[test]
fn pairing_controller_locked_open_timeout_bond_close_and_reset() {
    let cfg = PairingConfig {
        startup_guard: Duration::from_millis(500),
        debounce: Duration::from_millis(50),
        pairing_press: Duration::from_secs(3),
        reset_press: Duration::from_secs(10),
        pairing_window: Duration::from_secs(45),
    };
    let ctrl = PairingController::new(cfg);
    let t0 = Instant::from_secs(10);

    // Default state: Locked.
    assert!(!ctrl.is_pairing_open(t0));
    assert_eq!(ctrl.authorize_peer(true, t0), PeerAuthorization::AllowedBonded);
    assert_eq!(ctrl.authorize_peer(false, t0), PeerAuthorization::Rejected);

    // Short press (< 3 s) does nothing.
    assert_eq!(ctrl.evaluate_press_duration(Duration::from_millis(2999), t0), None);
    assert!(!ctrl.is_pairing_open(t0));

    // Long press (>= 3 s) opens 45 s PairingOpen window.
    assert_eq!(
        ctrl.evaluate_press_duration(Duration::from_secs(3), t0),
        Some(PairingAction::OpenedPairing)
    );
    assert!(ctrl.is_pairing_open(t0));
    assert_eq!(
        ctrl.authorize_peer(false, t0 + Duration::from_secs(44)),
        PeerAuthorization::AllowedForPairing
    );
    assert_eq!(
        ctrl.authorize_peer(true, t0 + Duration::from_secs(44)),
        PeerAuthorization::AllowedBonded
    );

    // Auto-closes when timer expires (at t0 + 45 s).
    assert!(!ctrl.is_pairing_open(t0 + Duration::from_secs(45)));
    assert_eq!(
        ctrl.authorize_peer(false, t0 + Duration::from_secs(45)),
        PeerAuthorization::Rejected
    );

    // Re-open and verify immediate close upon bond completion.
    let t1 = t0 + Duration::from_secs(60);
    assert_eq!(
        ctrl.evaluate_press_duration(Duration::from_secs(4), t1),
        Some(PairingAction::OpenedPairing)
    );
    assert!(ctrl.is_pairing_open(t1));
    assert!(ctrl.on_bond_completed());
    assert!(!ctrl.is_pairing_open(t1 + Duration::from_secs(1)));
    assert_eq!(
        ctrl.authorize_peer(false, t1 + Duration::from_secs(1)),
        PeerAuthorization::Rejected
    );

    // Very long press (>= 10 s) signals full bond reset and forces Locked.
    let t2 = t1 + Duration::from_secs(10);
    ctrl.open_pairing(t2);
    assert!(ctrl.is_pairing_open(t2));
    assert_eq!(
        ctrl.evaluate_press_duration(Duration::from_secs(10), t2),
        Some(PairingAction::BondResetRequested)
    );
    assert!(!ctrl.is_pairing_open(t2));
    assert!(ctrl.take_bond_reset_request());
    assert!(!ctrl.take_bond_reset_request());

    // Sanity check address matching works alongside identity matching.
    let bond = make_bond(7);
    let addr = bond.identity.addr;
    let mut flash = MockNorFlash::new_4mb();
    let mut store = BondStore::new(REGION_BOND_STORE);
    store.upsert(&mut flash, bond).unwrap();
    assert!(store.contains_address(&addr));
}

// ---------------------------------------------------------------------------
// 6. Static GATT Server Composition & Lifecycle State Channel Tests
// ---------------------------------------------------------------------------

mod composite_gatt {
    use trouble_host::prelude::*;

    #[gatt_service(uuid = "180f")]
    pub struct DownstreamBatteryService {
        #[characteristic(uuid = "2a19", read, notify)]
        pub level: u8,
    }

    #[gatt_server]
    pub struct DownstreamCompositeServer {
        pub ota: esp32_ble_ota::OtaService,
        pub battery: DownstreamBatteryService,
    }
}

#[test]
fn static_gatt_composition_and_state_channel_broadcast() {
    use composite_gatt::DownstreamCompositeServer;
    use trouble_host::prelude::{GapConfig, PeripheralConfig, appearance};

    let server = DownstreamCompositeServer::new_with_config(GapConfig::Peripheral(
        PeripheralConfig {
            name: "DownstreamApp",
            appearance: &appearance::UNKNOWN,
        },
    ))
    .expect("composite GATT server constructs cleanly");

    // Verify all 3 OTA characteristics have distinct handles and are recognized by is_ota_handle.
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.control_point.handle
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.data.handle
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.device_info.handle
    ));
    // Downstream service characteristic must NOT be claimed by OTA.
    assert!(!esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.battery.level.handle
    ));

    // Verify non-blocking OtaStateChannel broadcasts to multiple independent subscribers.
    let ch: OtaStateChannel<4> = OtaStateChannel::new();
    let mut rx_led = ch.receiver().unwrap();
    let mut rx_pwm = ch.receiver().unwrap();
    assert_eq!(ch.get(), OtaState::Idle);

    ch.set(OtaState::ErasingTarget);
    assert_eq!(rx_led.try_changed(), Some(OtaState::ErasingTarget));
    assert_eq!(rx_pwm.try_changed(), Some(OtaState::ErasingTarget));

    // Disconnect during active OTA transfer cleanly aborts without touching otadata.
    block_on(async {
        let mut engine = OtaEngine::new(MockOtaBackend::new(OtaSlot::Slot0), OtaEngineConfig::default());
        let now = Instant::from_secs(1);
        let (fw, digest) = make_firmware(4096, 0x99);
        engine
            .handle_control_write(
                &encode_cmd(ControlCommand::Start {
                    image_size: fw.len() as u32,
                    sha256: digest,
                }),
                now,
                &ch,
            )
            .await;
        assert!(engine.is_active());
        assert_eq!(ch.get(), OtaState::Transferring);

        engine.on_disconnect(&ch);
        assert!(!engine.is_active());
        assert_eq!(ch.get(), OtaState::Idle);
        assert_eq!(engine.backend().otadata_commits, 0);
    });
}

// ---------------------------------------------------------------------------
// 7. Shared Firmware Identity, BLE 5 Extended Advertising & ESP-IDF Image Hash Tests
// ---------------------------------------------------------------------------

#[test]
fn firmware_identity_short_full_mfg_and_gatt_round_trips() {
    use esp32_ble_ota::{
        BOOTSTRAP_FIRMWARE_NAME, DecodedIdentity, ExtendedAdvertisementPair, FirmwareIdentity,
        IDENTITY_COMPANY_ID, IdentityError,
    };

    let sha: [u8; 32] = Sha256::digest(b"example-firmware-binary").into();
    let id = FirmwareIdentity::new("plante", sha).unwrap();
    assert_eq!(id.firmware_name(), "plante");

    // Short Manufacturer Specific Data (8 lowercase hex chars + name).
    let mut short_buf = [0u8; 64];
    let short_len = id.encode_short_mfg_payload(&mut short_buf).unwrap();
    assert_eq!(short_len, 3 + 8 + "plante".len());
    match DecodedIdentity::decode_mfg_payload(&short_buf[..short_len]).unwrap() {
        DecodedIdentity::Short {
            sha256_hex_prefix,
            firmware_name,
        } => {
            assert_eq!(sha256_hex_prefix, id.short_sha256_hex());
            assert_eq!(firmware_name.as_str(), "plante");
        }
        other => panic!("Expected Short, got {other:?}"),
    }

    // Full Manufacturer Specific Data (64 lowercase hex chars + name).
    let mut full_buf = [0u8; 128];
    let full_len = id.encode_full_mfg_payload(&mut full_buf).unwrap();
    assert_eq!(full_len, 3 + 64 + "plante".len());
    match DecodedIdentity::decode_mfg_payload(&full_buf[..full_len]).unwrap() {
        DecodedIdentity::Full {
            sha256_hex,
            firmware_name,
        } => {
            assert_eq!(sha256_hex, id.sha256_hex());
            assert_eq!(firmware_name.as_str(), "plante");
            assert_eq!(&sha256_hex[..8], &id.short_sha256_hex());
        }
        other => panic!("Expected Full, got {other:?}"),
    }

    // GATT characteristic round-trip.
    let mut gatt_buf = [0u8; 64];
    let gatt_len = id.encode_gatt_value(&mut gatt_buf).unwrap();
    assert_eq!(gatt_len, 32 + "plante".len());
    assert_eq!(FirmwareIdentity::decode_gatt_value(&gatt_buf[..gatt_len]), Ok(id.clone()));

    // Reject invalid names / malformed payloads.
    assert_eq!(FirmwareIdentity::new("", sha), Err(IdentityError::InvalidName));
    assert_eq!(
        DecodedIdentity::decode_mfg_payload(&[0x00, 0x01, 0x01]),
        Err(IdentityError::MalformedRecord)
    );

    // Verify Legacy + Extended Advertising pair for ble-ota-bootstrap.
    let boot_id = FirmwareIdentity::new(BOOTSTRAP_FIRMWARE_NAME, sha).unwrap();
    let ext = ExtendedAdvertisementPair::build_bootstrap(&boot_id).unwrap();
    assert!(ext.adv_len <= 31);
    assert!(ext.legacy_scan_len <= 31);
    assert!(ext.scan_len <= 251);
    // Confirm Set 0 has no BTHome 0xFCD2 payload, carries Complete Local Name in legacy SCAN_RSP,
    // and Set 1 carries CID 0xFFFF + full 64-char hex.
    assert!(!ext.adv_bytes().windows(2).any(|w| w == [0xD2, 0xFC]));
    let legacy_scan = ext.legacy_scan_bytes();
    assert_eq!(legacy_scan[1], 0x09); // Complete Local Name
    assert_eq!(
        core::str::from_utf8(&legacy_scan[2..2 + (legacy_scan[0] as usize - 1)]).unwrap(),
        esp32_ble_ota::BOOTSTRAP_DEVICE_NAME
    );
    let scan = ext.scan_bytes();
    assert_eq!(scan[1], 0xFF);
    assert_eq!(u16::from_le_bytes([scan[2], scan[3]]), IDENTITY_COMPANY_ID);
    match DecodedIdentity::decode_mfg_payload(&scan[4..]).unwrap() {
        DecodedIdentity::Full {
            sha256_hex,
            firmware_name,
        } => {
            assert_eq!(sha256_hex, boot_id.sha256_hex());
            assert_eq!(firmware_name.as_str(), BOOTSTRAP_FIRMWARE_NAME);
        }
        other => panic!("Expected Full in scan_rsp, got {other:?}"),
    }
}

#[test]
fn esp_image_header_parser_matches_exact_firmware_bin_sha256() {
    use esp32_ble_ota::{ImageHashError, compute_partition_image_sha256};

    // Construct a synthetic valid ESP-IDF application binary with 2 segments + checksum + 32-byte trailer.
    let mut img = Vec::new();
    let mut hdr = [0u8; 24];
    hdr[0] = 0xE9; // ESP_IMAGE_HEADER_MAGIC
    hdr[1] = 2; // 2 segments
    hdr[23] = 1; // hash_appended = true
    img.extend_from_slice(&hdr);

    // Segment 0: 100 bytes
    img.extend_from_slice(&0x3C00_0020u32.to_le_bytes());
    img.extend_from_slice(&100u32.to_le_bytes());
    img.extend_from_slice(&vec![0xAA; 100]);

    // Segment 1: 4213 bytes (intentionally non-16-byte aligned)
    img.extend_from_slice(&0x4200_0020u32.to_le_bytes());
    img.extend_from_slice(&4213u32.to_le_bytes());
    img.extend_from_slice(&(0..4213usize).map(|i| (i * 7) as u8).collect::<Vec<_>>());

    // Pad to 16-byte boundary (at least 1 byte for XOR checksum)
    let padded_len = (img.len() + 16) & !15;
    img.resize(padded_len, 0x00);
    img[padded_len - 1] = 0xEF; // dummy XOR checksum

    // Append 32-byte ESP-IDF body hash trailer
    let body_hash: [u8; 32] = Sha256::digest(&img).into();
    img.extend_from_slice(&body_hash);

    // Expected sha256sum of the complete firmware.bin (including 32-byte trailer!)
    let expected_bin_sha256: [u8; 32] = Sha256::digest(&img).into();

    // Flash into ota_0 of MockNorFlash (with trailing erased 0xFF bytes in the partition)
    let mut flash = MockNorFlash::new_4mb();
    let mut aligned = img.clone();
    while aligned.len() % 4 != 0 {
        aligned.push(0xFF);
    }
    flash.write(OTA_0_OFFSET, &aligned).unwrap();

    let (parsed_len, computed_sha256) =
        compute_partition_image_sha256(&mut flash, OTA_0_OFFSET, OTA_SLOT_SIZE).unwrap();
    assert_eq!(parsed_len as usize, img.len());
    assert_eq!(computed_sha256, expected_bin_sha256);

    // Blank ota_1 (all 0xFF) must cleanly return InvalidImageHeader.
    assert_eq!(
        compute_partition_image_sha256(&mut flash, OTA_1_OFFSET, OTA_SLOT_SIZE),
        Err(ImageHashError::InvalidImageHeader)
    );
}
