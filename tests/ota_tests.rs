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

use esp32_ble_ota::ota_engine::{OtaEngine, OtaEngineConfig, OtaFlashBackend};
use esp32_ble_ota::otadata::{
    OTADATA_SECTOR0_OFFSET, OTADATA_SECTOR1_OFFSET, OtaSelectEntryRaw, OtaStateValue,
    active_otadata_sector, compute_next_otadata_write, esp_otadata_crc32,
};
use esp32_ble_ota::partitions::{
    BOOTLOADER_MAX_SIZE, BOOTLOADER_OFFSET, FLASH_MIN_CAPACITY, FLASH_SECTOR_SIZE,
    FLASH_SECTOR_SIZE_U32, NVS_OFFSET, NVS_SIZE, OTA_0_OFFSET, OTA_1_OFFSET, OTA_SLOT_SIZE,
    OTADATA_OFFSET, OTADATA_SIZE, OtaSlot, PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE,
    PartitionRegion, REGION_NVS, REGION_OTA_0, REGION_OTA_1, REGION_OTADATA, REGION_SPIFFS,
    SPIFFS_OFFSET, SPIFFS_SIZE, chip_id,
};
use esp32_ble_ota::protocol::{
    ControlCommand, ControlNotification, DeviceInfo, MAX_NOTIFICATION_LEN, OtaErrorCode,
    PROTOCOL_VERSION, WINDOW_SIZE, crc32_ieee,
};
use esp32_ble_ota::state::{OtaState, OtaStateChannel};
use esp32_ble_ota::uuid::{
    OTA_CONTROL_POINT_DESC, OTA_CONTROL_POINT_UUID_BYTES, OTA_CONTROL_POINT_UUID_STR,
    OTA_DATA_DESC, OTA_DATA_UUID_BYTES, OTA_DATA_UUID_STR, OTA_DEVICE_INFO_DESC,
    OTA_DEVICE_INFO_UUID_BYTES, OTA_DEVICE_INFO_UUID_STR, OTA_FIRMWARE_IDENTITY_DESC,
    OTA_FIRMWARE_IDENTITY_UUID_BYTES, OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_SERVICE_UUID_BYTES,
    OTA_SERVICE_UUID_STR,
};
use esp32_ble_ota::{
    ESP_IMAGE_CHECKSUM_MAGIC, ESP_IMAGE_HEADER_MAGIC, ImageHashError,
    compute_partition_image_sha256, validate_esp_image,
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
    expected_chip: Option<u16>,
}

impl MockOtaBackend {
    fn new(active_slot: OtaSlot) -> Self {
        Self::with_chip(active_slot, Some(chip_id::ESP32C3))
    }

    fn with_chip(active_slot: OtaSlot, expected_chip: Option<u16>) -> Self {
        let mut flash = MockNorFlash::new_4mb();
        // Seed protected regions with known canaries so tests prove OTA never touches them.
        flash.seed_canary(REGION_NVS, 0xA5);
        flash.seed_canary(REGION_SPIFFS, 0x5A);
        // Dirty the inactive slot so lazy per-sector erase is genuinely exercised.
        flash.seed_canary(active_slot.inactive().canonical_region(), 0x00);
        Self {
            flash,
            active_slot,
            selected_next_slot: active_slot,
            otadata_commits: 0,
            expected_chip,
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

    fn expected_chip_id(&self) -> Option<u16> {
        self.expected_chip
    }

    async fn erase_sector(&mut self, slot: OtaSlot, offset: u32) -> Result<(), Self::Error> {
        let region = slot.canonical_region();
        if offset % FLASH_SECTOR_SIZE_U32 != 0
            || !region.contains_range(offset, FLASH_SECTOR_SIZE_U32)
        {
            return Err(MockFlashError::OutOfBounds);
        }
        let start = region.offset + offset;
        self.flash.erase(start, start + FLASH_SECTOR_SIZE_U32)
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
    assert_eq!(be[6] >> 4, 4, "UUID {s} is not version 4");
    assert_eq!(be[8] >> 6, 0b10, "UUID {s} does not have RFC 4122 variant");
    be.reverse();
    be
}

/// Build a valid ESP-IDF application binary (`0xE9` header, `chip_id`, 2 4-byte-aligned segments,
/// real XOR checksum seeded with `0xEF`, and optional 32-byte appended SHA-256 body hash trailer).
fn make_valid_esp_firmware(
    seg1_len: usize,
    seed: u8,
    target_chip_id: u16,
    hash_appended: bool,
) -> (Vec<u8>, [u8; 32]) {
    assert_eq!(seg1_len % 4, 0, "ESP-IDF segment lengths must be 4-byte aligned");
    let mut img = Vec::new();
    let mut hdr = [0u8; 24];
    hdr[0] = ESP_IMAGE_HEADER_MAGIC;
    hdr[1] = 2; // 2 segments
    hdr[12..14].copy_from_slice(&target_chip_id.to_le_bytes());
    hdr[23] = u8::from(hash_appended);
    img.extend_from_slice(&hdr);

    let mut xor_sum = ESP_IMAGE_CHECKSUM_MAGIC;

    // Segment 0: 128 bytes
    let seg0 = vec![seed ^ 0xA5; 128];
    for &b in &seg0 {
        xor_sum ^= b;
    }
    img.extend_from_slice(&0x3C00_0020u32.to_le_bytes());
    img.extend_from_slice(&(seg0.len() as u32).to_le_bytes());
    img.extend_from_slice(&seg0);

    // Segment 1: `seg1_len` pseudo-random bytes
    let mut seg1 = Vec::with_capacity(seg1_len);
    let mut state: u32 = u32::from(seed).wrapping_mul(0x9E37_79B1) ^ 0xA5A5_5A5A;
    for i in 0..seg1_len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let b = ((state >> 24) as u8) ^ (i as u8);
        xor_sum ^= b;
        seg1.push(b);
    }
    img.extend_from_slice(&0x4200_0020u32.to_le_bytes());
    img.extend_from_slice(&(seg1.len() as u32).to_le_bytes());
    img.extend_from_slice(&seg1);

    // Pad to 16-byte boundary with XOR checksum in last byte.
    let padded_len = (img.len() + 16) & !15;
    img.resize(padded_len, 0x00);
    img[padded_len - 1] = xor_sum;

    if hash_appended {
        let body_hash: [u8; 32] = Sha256::digest(&img).into();
        img.extend_from_slice(&body_hash);
    }

    let file_sha256: [u8; 32] = Sha256::digest(&img).into();
    (img, file_sha256)
}

fn encode_cmd(cmd: ControlCommand) -> Vec<u8> {
    let mut buf = [0u8; 40];
    let len = cmd.encode(&mut buf).unwrap();
    buf[..len].to_vec()
}

async fn send_window(
    engine: &mut OtaEngine<MockOtaBackend>,
    offset: u32,
    window: &[u8],
    mtu_chunk: usize,
    now: Instant,
    state_ch: &OtaStateChannel<4>,
) -> ControlNotification {
    for packet in window.chunks(mtu_chunk) {
        assert_eq!(engine.handle_data_write(packet, now, state_ch).await, None);
    }
    let crc = crc32_ieee(window);
    let cmd = encode_cmd(ControlCommand::WindowEnd {
        offset,
        len: window.len() as u16,
        crc32: crc,
    });
    engine.handle_control_write(&cmd, now, state_ch).await.notification
}

// ---------------------------------------------------------------------------
// 1. UUID & Standard ESPHome 4 MB Partition Layout Invariants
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

    // All 0x2901 User Descriptions fit in a single default ATT Read Response (<= 22 bytes).
    for desc in [
        OTA_CONTROL_POINT_DESC,
        OTA_DATA_DESC,
        OTA_DEVICE_INFO_DESC,
        OTA_FIRMWARE_IDENTITY_DESC,
    ] {
        assert!(!desc.is_empty() && desc.len() <= 22, "0x2901 desc too long: {desc:?}");
    }
}

#[test]
fn standard_esphome_partition_layout_invariants_and_csv_consistency() {
    let regions = [
        PartitionRegion::new(BOOTLOADER_OFFSET, BOOTLOADER_MAX_SIZE),
        PartitionRegion::new(PARTITION_TABLE_OFFSET, PARTITION_TABLE_SIZE),
        REGION_NVS,
        REGION_OTADATA,
        REGION_OTA_0,
        REGION_OTA_1,
        REGION_SPIFFS,
    ];

    // Zero wasted gaps: every region touches the next cleanly up to 4 MB.
    for r in regions {
        assert!(r.is_sector_aligned(), "Region {r:?} not 4 KB aligned");
        assert!(r.end() <= FLASH_MIN_CAPACITY, "Region {r:?} exceeds 4 MB");
    }
    for pair in regions.windows(2) {
        assert_eq!(
            pair[0].end(),
            pair[1].offset,
            "Unexpected gap or overlap between {:?} and {:?}",
            pair[0],
            pair[1]
        );
    }
    assert_eq!(regions.last().unwrap().end(), FLASH_MIN_CAPACITY);

    // Symmetric A/B slots, 64 KB MMU aligned.
    assert_eq!(REGION_OTA_0.size, REGION_OTA_1.size);
    assert!(REGION_OTA_0.is_mmu_aligned());
    assert!(REGION_OTA_1.is_mmu_aligned());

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
            ("nvs", NVS_OFFSET, NVS_SIZE),
            ("otadata", OTADATA_OFFSET, OTADATA_SIZE),
            ("app0", OTA_0_OFFSET, OTA_SLOT_SIZE),
            ("app1", OTA_1_OFFSET, OTA_SLOT_SIZE),
            ("spiffs", SPIFFS_OFFSET, SPIFFS_SIZE),
        ]
    );
}

// ---------------------------------------------------------------------------
// 2. Wire Protocol v2 Codec Tests
// ---------------------------------------------------------------------------

#[test]
fn wire_protocol_v2_round_trips_and_rejects_malformed_frames() {
    let digest = [0x42u8; 32];
    let start = ControlCommand::Start {
        image_size: 0x0012_3456,
        sha256: digest,
    };
    let encoded = encode_cmd(start);
    assert_eq!(encoded.len(), 37);
    assert_eq!(ControlCommand::decode(&encoded), Ok(start));

    let win_end = ControlCommand::WindowEnd {
        offset: 0x0000_4000,
        len: 4096,
        crc32: 0xDEAD_BEEF,
    };
    let enc_we = encode_cmd(win_end);
    assert_eq!(enc_we.len(), 11);
    assert_eq!(ControlCommand::decode(&enc_we), Ok(win_end));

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
    assert_eq!(ControlCommand::decode(&[0x99]), Err(OtaErrorCode::InvalidCommand));
    assert_eq!(ControlCommand::decode(&encoded[..36]), Err(OtaErrorCode::InvalidCommand));
    assert_eq!(ControlCommand::decode(&enc_we[..10]), Err(OtaErrorCode::InvalidCommand));

    // Notifications
    let notifications = [
        (
            ControlNotification::Ready { resume_offset: 0x2000 },
            vec![0x81, 0x00, 0x20, 0x00, 0x00],
        ),
        (
            ControlNotification::ChunkAck {
                bytes_written: 0x0000_3000,
            },
            vec![0x82, 0x00, 0x30, 0x00, 0x00],
        ),
        (ControlNotification::CommitOk, vec![0x83]),
        (
            ControlNotification::WindowNak {
                expected_offset: 0x0000_1000,
            },
            vec![0x84, 0x00, 0x10, 0x00, 0x00],
        ),
        (
            ControlNotification::Error(OtaErrorCode::InvalidImage),
            vec![0xFF, 0x0D],
        ),
    ];
    for (ntf, expected) in notifications {
        let mut buf = [0u8; MAX_NOTIFICATION_LEN];
        let len = ntf.encode(&mut buf);
        assert_eq!(&buf[..len], expected.as_slice());
        assert_eq!(ControlNotification::decode(&buf[..len]), Ok(ntf));
    }

    // Device Info (protocol v2)
    let info = DeviceInfo::new(OtaSlot::Slot1, OTA_SLOT_SIZE);
    assert_eq!(info.protocol_version, 2);
    let raw = info.encode();
    assert_eq!(raw[0], PROTOCOL_VERSION);
    assert_eq!(raw[1], 1);
    assert_eq!(DeviceInfo::decode(&raw), Ok(info));
}

// ---------------------------------------------------------------------------
// 3. Atomic ESP-IDF otadata CRC-32 & Rollback State Machine Tests
// ---------------------------------------------------------------------------

#[test]
fn otadata_crc_and_atomic_switching_match_esp_bootloader_vectors() {
    // Exact byte vectors from esp-bootloader-esp-idf's unit tests:
    const SLOT_COUNT_1_VALID: [u8; 32] = [
        1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 2, 0, 0, 0, 154, 152, 67, 71,
    ];
    const SLOT_COUNT_2_NEW: [u8; 32] = [
        2, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 0, 0, 0, 0, 116, 55, 246, 85,
    ];
    const SLOT_COUNT_3_PENDING: [u8; 32] = [
        3, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 1, 0, 0, 0, 17, 80, 74, 237,
    ];

    assert_eq!(
        OtaSelectEntryRaw {
            ota_seq: 1,
            ota_state: OtaStateValue::Valid
        }
        .encode(),
        SLOT_COUNT_1_VALID
    );
    assert_eq!(
        OtaSelectEntryRaw {
            ota_seq: 2,
            ota_state: OtaStateValue::New
        }
        .encode(),
        SLOT_COUNT_2_NEW
    );
    assert_eq!(
        OtaSelectEntryRaw {
            ota_seq: 3,
            ota_state: OtaStateValue::PendingVerify
        }
        .encode(),
        SLOT_COUNT_3_PENDING
    );

    assert_eq!(
        OtaSelectEntryRaw::decode(&SLOT_COUNT_1_VALID),
        Some(OtaSelectEntryRaw {
            ota_seq: 1,
            ota_state: OtaStateValue::Valid
        })
    );
    assert_eq!(OtaSelectEntryRaw::decode(&[0xFF; 32]), None);
    assert_eq!(esp_otadata_crc32(&1u32.to_le_bytes()), u32::from_le_bytes([154, 152, 67, 71]));

    // Initial blank otadata -> activate Slot1 writes seq=2, New to sector 0.
    let (off, entry) = compute_next_otadata_write(None, None, OtaSlot::Slot1);
    assert_eq!(off, OTADATA_SECTOR0_OFFSET);
    assert_eq!(entry.ota_seq, 2);
    assert_eq!(entry.ota_state, OtaStateValue::New);
    assert_eq!(entry.selected_slot(), OtaSlot::Slot1);

    // Slot0 Valid (seq=1) in sector 0 -> activate Slot1 writes seq=2, New to sector 1.
    let e0 = Some(OtaSelectEntryRaw {
        ota_seq: 1,
        ota_state: OtaStateValue::Valid,
    });
    let (off, entry) = compute_next_otadata_write(e0, None, OtaSlot::Slot1);
    assert_eq!(off, OTADATA_SECTOR1_OFFSET);
    assert_eq!(entry.ota_seq, 2);
    assert_eq!(entry.ota_state, OtaStateValue::New);

    // Post-rollback scenario:
    // Sector 0 = Slot0 Valid (seq=1), Sector 1 = Slot1 Aborted (seq=2) after failed boot.
    // Device rolled back to Slot0 and now flashes a fixed firmware into Slot1.
    // Must advance strictly above seq=2 to seq=4 (even -> Slot1) in inactive sector 0 with New!
    let e1_aborted = Some(OtaSelectEntryRaw {
        ota_seq: 2,
        ota_state: OtaStateValue::Aborted,
    });
    assert_eq!(active_otadata_sector(e0, e1_aborted), Some((1, e1_aborted.unwrap())));
    let (off, entry) = compute_next_otadata_write(e0, e1_aborted, OtaSlot::Slot1);
    assert_eq!(off, OTADATA_SECTOR0_OFFSET);
    assert_eq!(entry.ota_seq, 4);
    assert_eq!(entry.ota_state, OtaStateValue::New);
    assert_eq!(entry.selected_slot(), OtaSlot::Slot1);
}

// ---------------------------------------------------------------------------
// 4. Windowed OTA Transfer, Window Retry (WINDOW_NAK), and Resume Tests
// ---------------------------------------------------------------------------

#[test]
fn ota_happy_path_slot0_to_slot1_with_lazy_erase_and_validation() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let backend = MockOtaBackend::new(OtaSlot::Slot0);
        let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
        let now = Instant::from_secs(10);

        let info = engine.device_info().unwrap();
        assert_eq!(info.protocol_version, 2);
        assert_eq!(info.active_slot, OtaSlot::Slot0);
        assert_eq!(info.max_slot_size, OTA_SLOT_SIZE);

        // Valid ~14 KB ESP32-C3 image with appended SHA-256 trailer.
        let (fw, digest) = make_valid_esp_firmware(14_000, 0x11, chip_id::ESP32C3, true);
        let start_cmd = encode_cmd(ControlCommand::Start {
            image_size: fw.len() as u32,
            sha256: digest,
        });

        let start_out = engine.handle_control_write(&start_cmd, now, &state_ch).await;
        assert_eq!(
            start_out.notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        assert!(!start_out.should_reboot);
        assert_eq!(state_ch.get(), OtaState::Transferring);
        // Lazy per-sector erase: zero sectors erased on START!
        assert_eq!(engine.backend().flash.erase_count, 0);

        let mut offset = 0u32;
        for window in fw.chunks(WINDOW_SIZE) {
            let ntf = send_window(&mut engine, offset, window, 244, now, &state_ch).await;
            offset += window.len() as u32;
            assert_eq!(
                ntf,
                ControlNotification::ChunkAck {
                    bytes_written: offset
                }
            );
        }

        let commit_out = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
            .await;
        assert_eq!(commit_out.notification, ControlNotification::CommitOk);
        assert!(commit_out.should_reboot);
        assert_eq!(state_ch.get(), OtaState::Rebooting);

        let b = engine.backend();
        assert_eq!(b.selected_next_slot, OtaSlot::Slot1);
        assert_eq!(b.otadata_commits, 1);
        let slot1_start = OTA_1_OFFSET as usize;
        assert_eq!(&b.flash.mem[slot1_start..slot1_start + fw.len()], fw.as_slice());

        // Protected partitions untouched.
        b.flash.verify_canary(REGION_NVS, 0xA5);
        b.flash.verify_canary(REGION_SPIFFS, 0x5A);
    });
}

#[test]
fn ota_recovers_from_dropped_packet_via_window_nak_and_resumes_after_disconnect() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let backend = MockOtaBackend::new(OtaSlot::Slot1);
        let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
        let now = Instant::from_secs(20);

        let (fw, digest) = make_valid_esp_firmware(12_000, 0x77, chip_id::ESP32C3, true);
        let start_cmd = encode_cmd(ControlCommand::Start {
            image_size: fw.len() as u32,
            sha256: digest,
        });

        let out = engine.handle_control_write(&start_cmd, now, &state_ch).await;
        assert_eq!(out.notification, ControlNotification::Ready { resume_offset: 0 });

        // Window 0 succeeds normally.
        let w0 = &fw[0..WINDOW_SIZE];
        assert_eq!(
            send_window(&mut engine, 0, w0, 509, now, &state_ch).await,
            ControlNotification::ChunkAck {
                bytes_written: WINDOW_SIZE as u32
            }
        );

        // Window 1: simulate a dropped Write-Without-Response packet (omit last 200 bytes).
        let w1 = &fw[WINDOW_SIZE..2 * WINDOW_SIZE];
        for packet in w1[..w1.len() - 200].chunks(509) {
            assert_eq!(engine.handle_data_write(packet, now, &state_ch).await, None);
        }
        let nak = engine
            .handle_control_write(
                &encode_cmd(ControlCommand::WindowEnd {
                    offset: WINDOW_SIZE as u32,
                    len: w1.len() as u16,
                    crc32: crc32_ieee(w1),
                }),
                now,
                &state_ch,
            )
            .await;
        assert_eq!(
            nak.notification,
            ControlNotification::WindowNak {
                expected_offset: WINDOW_SIZE as u32
            }
        );
        assert!(engine.is_active());

        // Re-stream ONLY Window 1 -> succeeds immediately!
        assert_eq!(
            send_window(&mut engine, WINDOW_SIZE as u32, w1, 509, now, &state_ch).await,
            ControlNotification::ChunkAck {
                bytes_written: (2 * WINDOW_SIZE) as u32
            }
        );

        // Simulate BLE disconnect mid-transfer after 8 KB persisted!
        engine.on_disconnect(&state_ch);
        assert!(!engine.is_active());
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Reconnect and send START for the exact same firmware -> resumes at 8192!
        let resume_out = engine.handle_control_write(&start_cmd, now, &state_ch).await;
        assert_eq!(
            resume_out.notification,
            ControlNotification::Ready {
                resume_offset: (2 * WINDOW_SIZE) as u32
            }
        );

        // Stream remaining windows from resume_offset to end.
        let mut offset = 2 * WINDOW_SIZE;
        while offset < fw.len() {
            let end = (offset + WINDOW_SIZE).min(fw.len());
            let win = &fw[offset..end];
            let ntf = send_window(&mut engine, offset as u32, win, 509, now, &state_ch).await;
            offset = end;
            assert_eq!(
                ntf,
                ControlNotification::ChunkAck {
                    bytes_written: offset as u32
                }
            );
        }

        let commit = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
            .await;
        assert_eq!(commit.notification, ControlNotification::CommitOk);
        assert!(commit.should_reboot);
        assert_eq!(engine.backend().selected_next_slot, OtaSlot::Slot0);
    });
}

// ---------------------------------------------------------------------------
// 5. ESP-IDF Image Validation Rejection Tests (Brick Prevention)
// ---------------------------------------------------------------------------

#[test]
fn ota_commit_rejects_wrong_chip_bad_magic_bad_checksum_and_bad_appended_hash() {
    let cases: [(&str, Vec<u8>); 4] = [
        // 1. Wrong target chip (ESP32-C6 binary sent to ESP32-C3 device!)
        (
            "wrong chip_id",
            make_valid_esp_firmware(4096, 0x22, chip_id::ESP32C6, true).0,
        ),
        // 2. Non-ESP-IDF file (e.g., raw ELF magic instead of 0xE9)
        ("raw ELF / bad magic", {
            let mut v = vec![0x7F, b'E', b'L', b'F'];
            v.resize(4096, 0x11);
            v
        }),
        // 3. Corrupt XOR checksum byte
        ("corrupt XOR checksum", {
            let mut v = make_valid_esp_firmware(4096, 0x33, chip_id::ESP32C3, false).0;
            let last = v.len() - 1;
            v[last] ^= 0x01;
            v
        }),
        // 4. Corrupt appended ESP-IDF SHA-256 trailer
        ("corrupt appended SHA-256 trailer", {
            let mut v = make_valid_esp_firmware(4096, 0x44, chip_id::ESP32C3, true).0;
            let last = v.len() - 1;
            v[last] ^= 0x80;
            v
        }),
    ];

    block_on(async {
        for (label, bad_fw) in cases {
            let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
            let backend = MockOtaBackend::with_chip(OtaSlot::Slot0, Some(chip_id::ESP32C3));
            let mut engine = OtaEngine::new(backend, OtaEngineConfig::default());
            let now = Instant::from_secs(1);

            // Even with a matching transport SHA-256, ESP-IDF validation MUST reject it!
            let matching_sha: [u8; 32] = Sha256::digest(&bad_fw).into();
            let start = engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: bad_fw.len() as u32,
                        sha256: matching_sha,
                    }),
                    now,
                    &state_ch,
                )
                .await;
            assert_eq!(
                start.notification,
                ControlNotification::Ready { resume_offset: 0 },
                "case {label}"
            );

            let mut off = 0u32;
            for win in bad_fw.chunks(WINDOW_SIZE) {
                let ntf = send_window(&mut engine, off, win, 509, now, &state_ch).await;
                off += win.len() as u32;
                assert_eq!(
                    ntf,
                    ControlNotification::ChunkAck { bytes_written: off },
                    "case {label}"
                );
            }

            let commit = engine
                .handle_control_write(&encode_cmd(ControlCommand::Commit), now, &state_ch)
                .await;
            assert_eq!(
                commit.notification,
                ControlNotification::Error(OtaErrorCode::InvalidImage),
                "case {label} must fail with InvalidImage"
            );
            assert!(!commit.should_reboot);
            assert_eq!(engine.backend().otadata_commits, 0, "otadata touched on {label}");
            assert_eq!(state_ch.get(), OtaState::Idle);
        }
    });
}

#[test]
fn ota_error_paths_size_abort_timeout_incomplete_hash_mismatch_and_flash_fault() {
    block_on(async {
        let state_ch: OtaStateChannel<4> = OtaStateChannel::new();
        let mut engine = OtaEngine::new(
            MockOtaBackend::new(OtaSlot::Slot0),
            OtaEngineConfig {
                transfer_timeout: Duration::from_secs(10),
                erase_full_slot: false,
                validate_esp_image: true,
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

        // Data while Idle rejected.
        assert_eq!(
            engine.handle_data_write(&[1, 2, 3], t0, &state_ch).await,
            Some(ControlNotification::Error(OtaErrorCode::InvalidState))
        );

        let (fw, digest) = make_valid_esp_firmware(8192, 0x55, chip_id::ESP32C3, true);
        let start_cmd = encode_cmd(ControlCommand::Start {
            image_size: fw.len() as u32,
            sha256: digest,
        });

        // Start, write window 0, then ABORT -> clears checkpoint so next START resumes from 0.
        assert_eq!(
            engine.handle_control_write(&start_cmd, t0, &state_ch).await.notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        assert_eq!(
            send_window(&mut engine, 0, &fw[..WINDOW_SIZE], 509, t0, &state_ch).await,
            ControlNotification::ChunkAck {
                bytes_written: WINDOW_SIZE as u32
            }
        );
        let abort_out = engine
            .handle_control_write(&encode_cmd(ControlCommand::Abort), t0, &state_ch)
            .await;
        assert_eq!(abort_out.notification, ControlNotification::Error(OtaErrorCode::Aborted));
        assert_eq!(state_ch.get(), OtaState::Idle);

        // Start again -> resume_offset is 0 because ABORT cleared checkpoint; premature COMMIT fails.
        assert_eq!(
            engine.handle_control_write(&start_cmd, t0, &state_ch).await.notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        let commit_early = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), t0, &state_ch)
            .await;
        assert_eq!(
            commit_early.notification,
            ControlNotification::Error(OtaErrorCode::IncompleteImage)
        );

        // Inactivity timeout.
        assert_eq!(
            engine.handle_control_write(&start_cmd, t0, &state_ch).await.notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        assert_eq!(engine.check_timeout(t0 + Duration::from_secs(9), &state_ch), None);
        assert_eq!(
            engine.check_timeout(t0 + Duration::from_secs(10), &state_ch),
            Some(ControlNotification::Error(OtaErrorCode::Timeout))
        );

        // SHA-256 mismatch against START digest.
        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0xFF;
        assert_eq!(
            engine
                .handle_control_write(
                    &encode_cmd(ControlCommand::Start {
                        image_size: fw.len() as u32,
                        sha256: wrong_digest,
                    }),
                    t0,
                    &state_ch,
                )
                .await
                .notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        let mut off = 0u32;
        for win in fw.chunks(WINDOW_SIZE) {
            let ntf = send_window(&mut engine, off, win, 509, t0, &state_ch).await;
            off += win.len() as u32;
            assert_eq!(ntf, ControlNotification::ChunkAck { bytes_written: off });
        }
        let commit_bad = engine
            .handle_control_write(&encode_cmd(ControlCommand::Commit), t0, &state_ch)
            .await;
        assert_eq!(
            commit_bad.notification,
            ControlNotification::Error(OtaErrorCode::HashMismatch)
        );
        assert_eq!(engine.backend().otadata_commits, 0);

        // Injected Flash write fault.
        assert_eq!(
            engine.handle_control_write(&start_cmd, t0, &state_ch).await.notification,
            ControlNotification::Ready { resume_offset: 0 }
        );
        let next_write = engine.backend().flash.write_count + 1;
        engine.backend_mut().flash.fail_on_write = Some(next_write);
        assert_eq!(
            send_window(&mut engine, 0, &fw[..WINDOW_SIZE], 509, t0, &state_ch).await,
            ControlNotification::Error(OtaErrorCode::FlashError)
        );
        assert_eq!(state_ch.get(), OtaState::Idle);
    });
}

// ---------------------------------------------------------------------------
// 6. Static GATT Server Composition (Including CCCD Handle) & State Channel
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
fn static_gatt_composition_includes_cccd_handle_and_broadcasts_state() {
    use composite_gatt::DownstreamCompositeServer;
    use trouble_host::prelude::{GapConfig, PeripheralConfig, appearance};

    let server = DownstreamCompositeServer::new_with_config(GapConfig::Peripheral(
        PeripheralConfig {
            name: "DownstreamApp",
            appearance: &appearance::UNKNOWN,
        },
    ))
    .expect("composite GATT server constructs cleanly");

    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.control_point.handle
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.control_point.cccd_handle.expect("control_point has CCCD")
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.data.handle
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.device_info.handle
    ));
    assert!(esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.ota.firmware_identity.handle
    ));
    assert!(!esp32_ble_ota::OtaGattHandler::<MockOtaBackend>::is_ota_handle(
        &server.ota,
        server.battery.level.handle
    ));

    // Verify every OtaService characteristic exposes both 0x2901 (User Description) and
    // 0x2904 (Presentation Format) descriptors immediately after its value/CCCD handle.
    let uuid_2901: trouble_host::prelude::Uuid =
        trouble_host::prelude::descriptors::CHARACTERISTIC_USER_DESCRIPTION.into();
    let uuid_2904: trouble_host::prelude::Uuid =
        trouble_host::prelude::descriptors::CHARACTERISTIC_PRESENTATION_FORMAT.into();
    let table = server.table();
    let ota_chars = [
        (server.ota.control_point.handle, server.ota.control_point.cccd_handle),
        (server.ota.data.handle, server.ota.data.cccd_handle),
        (server.ota.device_info.handle, server.ota.device_info.cccd_handle),
        (server.ota.firmware_identity.handle, server.ota.firmware_identity.cccd_handle),
    ];
    for (val_h, cccd_h) in ota_chars {
        let first_desc = cccd_h.unwrap_or(val_h) + 1;
        assert_eq!(table.uuid(first_desc), Some(uuid_2901), "missing 0x2901 after handle {val_h}");
        assert_eq!(table.uuid(first_desc + 1), Some(uuid_2904), "missing 0x2904 after handle {val_h}");
    }

    let ch: OtaStateChannel<4> = OtaStateChannel::new();
    let mut rx_led = ch.receiver().unwrap();
    let mut rx_pwm = ch.receiver().unwrap();
    assert_eq!(ch.get(), OtaState::Idle);

    ch.set(OtaState::Transferring);
    assert_eq!(rx_led.try_changed(), Some(OtaState::Transferring));
    assert_eq!(rx_pwm.try_changed(), Some(OtaState::Transferring));
}

// ---------------------------------------------------------------------------
// 7. Shared Firmware Identity, Extended Advertising & Direct Image Validator Tests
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

    let mut gatt_buf = [0u8; 64];
    let gatt_len = id.encode_gatt_value(&mut gatt_buf).unwrap();
    assert_eq!(gatt_len, 32 + "plante".len());
    assert_eq!(FirmwareIdentity::decode_gatt_value(&gatt_buf[..gatt_len]), Ok(id.clone()));

    assert_eq!(FirmwareIdentity::new("", sha), Err(IdentityError::InvalidName));
    assert_eq!(
        DecodedIdentity::decode_mfg_payload(&[0x00, 0x01, 0x01]),
        Err(IdentityError::MalformedRecord)
    );

    let boot_id = FirmwareIdentity::new(BOOTSTRAP_FIRMWARE_NAME, sha).unwrap();
    let ext = ExtendedAdvertisementPair::build_bootstrap(&boot_id).unwrap();
    assert!(ext.adv_len <= 31);
    assert!(ext.legacy_scan_len <= 31);
    assert!(ext.scan_len <= 251);
    assert!(!ext.adv_bytes().windows(2).any(|w| w == [0xD2, 0xFC]));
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
fn esp_image_validator_matches_sha256_and_detects_corruption() {
    let (img, expected_bin_sha256) = make_valid_esp_firmware(4212, 0x99, chip_id::ESP32C3, true);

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

    let (summary, validated_sha256) =
        validate_esp_image(&mut flash, OTA_0_OFFSET, img.len() as u32, Some(chip_id::ESP32C3))
            .unwrap();
    assert_eq!(summary.chip_id, chip_id::ESP32C3);
    assert_eq!(summary.total_len as usize, img.len());
    assert_eq!(validated_sha256, expected_bin_sha256);

    // Wrong expected chip ID rejected.
    assert_eq!(
        validate_esp_image(&mut flash, OTA_0_OFFSET, img.len() as u32, Some(chip_id::ESP32C6)),
        Err(ImageHashError::ChipIdMismatch {
            expected: chip_id::ESP32C6,
            found: chip_id::ESP32C3,
        })
    );

    // Blank ota_1 rejected cleanly.
    assert_eq!(
        compute_partition_image_sha256(&mut flash, OTA_1_OFFSET, OTA_SLOT_SIZE),
        Err(ImageHashError::InvalidImageHeader)
    );
}
