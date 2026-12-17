//! `esp32-ble-ota` — Host CLI tool to push an ESP-IDF `.bin` firmware image over BLE
//! to a device running `esp32-ble-ota` (Protocol v2), identified by its MAC address.
//!
//! Workflow:
//! 1. Locally validates the ESP-IDF `.bin` image (magic, segments, XOR checksum, SHA-256).
//! 2. Connects to the target MAC over BLE GATT and verifies `FirmwareIdentity` & `DeviceInfo`
//!    (short-circuiting cleanly if the device is already running the exact same SHA-256).
//! 3. Streams 4 KB CRC-32 checked windows with automatic `WINDOW_NAK` retries and
//!    disconnect-resume checkpoint recovery, then sends `COMMIT` and awaits `COMMIT_OK`.
//! 4. Waits for device reboot and re-reads `FirmwareIdentity` to confirm the new firmware
//!    is running and did not trigger a bootloader rollback.

use std::fmt;
use std::future::Future;
use std::io::Write as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use btleplug::api::{
    BDAddr, Central, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use clap::Parser;
use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};
use esp32_ble_ota::{
    ControlCommand, ControlNotification, DeviceInfo, EspImageSummary, FirmwareIdentity,
    OTA_CONTROL_POINT_UUID_STR, OTA_DATA_UUID_STR, OTA_DEVICE_INFO_UUID_STR,
    OTA_FIRMWARE_IDENTITY_UUID_STR, OTA_SERVICE_UUID_STR, OtaErrorCode, PROTOCOL_VERSION,
    WINDOW_SIZE, chip_id, crc32_ieee, validate_esp_image,
};
use futures::StreamExt;
use tokio::sync::mpsc;
use uuid::Uuid;

const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_WINDOW_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_CHUNK_SIZE: usize = 20;
const MAX_CHUNK_SIZE: usize = 495;

#[derive(Parser, Debug)]
#[command(
    name = "esp32-ble-ota",
    version,
    about = "Push an ESP-IDF firmware .bin over BLE to an esp32-ble-ota device by MAC address"
)]
struct Cli {
    /// Target device Bluetooth MAC address (e.g. AA:BB:CC:DD:EE:FF).
    mac: String,

    /// Path to the raw ESP-IDF application firmware binary (.bin).
    firmware: PathBuf,

    /// Flash even if the device already reports the exact same firmware SHA-256.
    #[arg(long)]
    force: bool,

    /// Skip post-reboot Firmware Identity verification.
    #[arg(long)]
    skip_verify: bool,

    /// BLE scan timeout in seconds when searching for the target MAC.
    #[arg(long, default_value_t = 15)]
    scan_timeout: u64,

    /// Seconds to wait after COMMIT_OK before reconnecting to verify the new version.
    #[arg(long, default_value_t = 8)]
    reboot_wait: u64,

    /// Number of post-reboot reconnect attempts when verifying the new version.
    #[arg(long, default_value_t = 5)]
    verify_attempts: u32,

    /// Maximum consecutive WINDOW_NAK retries per 4 KB window.
    #[arg(long, default_value_t = 8)]
    max_window_retries: u32,

    /// Maximum reconnect-and-resume attempts if the BLE link drops mid-transfer.
    #[arg(long, default_value_t = 3)]
    max_session_retries: u32,

    /// ATT Write Without Response payload size in bytes (20..=495; 244 aligns 1:1 with BLE DLE 251).
    #[arg(long, default_value_t = 244)]
    chunk_size: usize,

    /// Optional delay in milliseconds between consecutive Write Without Response data chunks.
    #[arg(long, default_value_t = 0)]
    chunk_delay_ms: u64,

    /// BLE adapter index to use (0 = default adapter).
    #[arg(long, default_value_t = 0)]
    adapter: usize,
}

// ---------------------------------------------------------------------------
// In-memory ReadNorFlash adapter for local ESP-IDF image validation
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SliceFlashError;

impl NorFlashError for SliceFlashError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::OutOfBounds
    }
}

struct SliceFlash<'a>(&'a [u8]);

impl ErrorType for SliceFlash<'_> {
    type Error = SliceFlashError;
}

impl ReadNorFlash for SliceFlash<'_> {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(SliceFlashError)?;
        if end > self.0.len() {
            return Err(SliceFlashError);
        }
        bytes.copy_from_slice(&self.0[start..end]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.0.len()
    }
}

fn validate_local_firmware(image: &[u8]) -> Result<(EspImageSummary, [u8; 32]), String> {
    if image.is_empty() {
        return Err("firmware file is empty".to_string());
    }
    let len = u32::try_from(image.len())
        .map_err(|_| format!("firmware file too large ({} bytes)", image.len()))?;
    let mut flash = SliceFlash(image);
    validate_esp_image(&mut flash, 0, len, None)
        .map_err(|e| format!("invalid ESP-IDF firmware image: {e:?}"))
}

fn chip_name(id: u16) -> &'static str {
    match id {
        chip_id::ESP32 => "ESP32",
        chip_id::ESP32S2 => "ESP32-S2",
        chip_id::ESP32C3 => "ESP32-C3",
        chip_id::ESP32S3 => "ESP32-S3",
        chip_id::ESP32C2 => "ESP32-C2",
        chip_id::ESP32C6 => "ESP32-C6",
        chip_id::ESP32H2 => "ESP32-H2",
        _ => "unknown",
    }
}

fn format_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn short_hex(bytes: &[u8; 32]) -> String {
    format_hex(&bytes[..4])
}

/// Parse a Bluetooth MAC address in `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF` form.
fn parse_mac(input: &str) -> Result<BDAddr, String> {
    let trimmed = input.trim();
    let normalized = trimmed.replace('-', ":");
    let parts: Vec<&str> = normalized.split(':').collect();
    if parts.len() != 6 {
        return Err(format!(
            "invalid MAC address '{input}' (expected AA:BB:CC:DD:EE:FF)"
        ));
    }
    let mut octets = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(format!(
                "invalid MAC address '{input}' (expected 2 hex digits per octet)"
            ));
        }
        octets[i] = u8::from_str_radix(part, 16)
            .map_err(|_| format!("invalid hex octet '{part}' in MAC address '{input}'"))?;
    }
    Ok(BDAddr::from(octets))
}

fn format_ota_error(code: OtaErrorCode) -> String {
    let detail = match code {
        OtaErrorCode::InvalidCommand => "invalid command or length",
        OtaErrorCode::InvalidState => "invalid session state",
        OtaErrorCode::InvalidImageSize => "invalid image size",
        OtaErrorCode::ImageTooLarge => "image exceeds inactive OTA slot capacity",
        OtaErrorCode::FlashError => "SPI flash erase/write/read error",
        OtaErrorCode::HashMismatch => "flash readback SHA-256 mismatch",
        OtaErrorCode::WindowOverflow => "window length overflow",
        OtaErrorCode::IncompleteImage => "incomplete image on COMMIT",
        OtaErrorCode::Timeout => "device transfer inactivity timeout",
        OtaErrorCode::SlotSwitchError => "atomic otadata slot switch failed",
        OtaErrorCode::Aborted => "aborted by central",
        OtaErrorCode::InvalidImage => {
            "ESP-IDF image validation failed on device (wrong chip_id, magic, checksum, or hash)"
        }
    };
    format!("device returned ERROR 0x{:02X} ({code:?}: {detail})", code.as_u8())
}

// ---------------------------------------------------------------------------
// Abstract BLE GATT OTA link (enables deterministic unit testing)
// ---------------------------------------------------------------------------

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedIdentity {
    firmware_name: String,
    sha256: [u8; 32],
}

impl ParsedIdentity {
    fn from_gatt(raw: &[u8]) -> Result<Self, String> {
        let id = FirmwareIdentity::decode_gatt_value(raw)
            .map_err(|e| format!("malformed FirmwareIdentity characteristic ({e:?})"))?;
        Ok(Self {
            firmware_name: id.firmware_name().to_string(),
            sha256: *id.sha256(),
        })
    }
}

trait OtaLink: Send {
    fn read_device_info(&mut self) -> BoxFuture<'_, Result<DeviceInfo, String>>;
    fn read_firmware_identity(&mut self) -> BoxFuture<'_, Result<Option<ParsedIdentity>, String>>;
    fn subscribe_control_point(
        &mut self,
    ) -> BoxFuture<'_, Result<mpsc::UnboundedReceiver<Vec<u8>>, String>>;
    fn write_control_point(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>>;
    fn write_data_no_rsp(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>>;
    fn disconnect(&mut self) -> BoxFuture<'_, ()>;
}

trait OtaConnector: Send + Sync {
    type Link: OtaLink;
    fn connect(&self) -> BoxFuture<'_, Result<Self::Link, String>>;
}

// ---------------------------------------------------------------------------
// Transfer & Verification Engine (Protocol v2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TransferOptions {
    force: bool,
    skip_verify: bool,
    reboot_wait: Duration,
    verify_attempts: u32,
    verify_retry_delay: Duration,
    max_window_retries: u32,
    max_session_retries: u32,
    chunk_size: usize,
    chunk_delay: Duration,
    start_timeout: Duration,
    window_timeout: Duration,
    commit_timeout: Duration,
    show_progress: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum FlashOutcome {
    UpToDate {
        identity: ParsedIdentity,
    },
    Updated {
        previous: Option<ParsedIdentity>,
        current: Option<ParsedIdentity>,
        bytes_written: usize,
        resume_offset: u32,
        window_retries: u32,
        duration: Duration,
    },
    RolledBack {
        previous: Option<ParsedIdentity>,
        current: ParsedIdentity,
        expected_sha256: [u8; 32],
    },
}

#[derive(Debug)]
enum SessionError {
    /// Device rejected the transfer or image deterministically — do not retry.
    Fatal(String),
    /// Transient BLE transport/timeout error — eligible for reconnect & resume.
    Transient(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fatal(msg) | Self::Transient(msg) => f.write_str(msg),
        }
    }
}

async fn wait_notification(
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    timeout: Duration,
    label: &str,
) -> Result<ControlNotification, SessionError> {
    let raw = tokio::time::timeout(timeout, rx.recv())
        .await
        .map_err(|_| {
            SessionError::Transient(format!(
                "timed out after {}s waiting for {label}",
                timeout.as_secs()
            ))
        })?
        .ok_or_else(|| {
            SessionError::Transient(format!(
                "Control Point notification stream closed while waiting for {label}"
            ))
        })?;

    ControlNotification::decode(&raw).map_err(|_| {
        SessionError::Fatal(format!(
            "malformed Control Point notification ({} bytes: {})",
            raw.len(),
            format_hex(&raw)
        ))
    })
}

async fn run_ota_transfer<L: OtaLink>(
    link: &mut L,
    image: &[u8],
    digest: [u8; 32],
    opts: &TransferOptions,
) -> Result<FlashOutcome, SessionError> {
    let image_size = u32::try_from(image.len())
        .map_err(|_| SessionError::Fatal("firmware image exceeds u32::MAX".to_string()))?;

    // 1. Read optional Firmware Identity and short-circuit if already up to date.
    let previous = link
        .read_firmware_identity()
        .await
        .map_err(SessionError::Transient)?;
    if let Some(ref id) = previous {
        eprintln!(
            "Device firmware: {} (sha256: {})",
            id.firmware_name,
            format_hex(&id.sha256)
        );
        if id.sha256 == digest && !opts.force {
            return Ok(FlashOutcome::UpToDate {
                identity: id.clone(),
            });
        }
    }

    // 2. Read & verify Device Info (protocol version and inactive slot capacity).
    let info = link
        .read_device_info()
        .await
        .map_err(SessionError::Transient)?;
    eprintln!(
        "Device info:     protocol v{}, active slot {}, max slot size {} bytes",
        info.protocol_version,
        info.active_slot.as_u8(),
        info.max_slot_size
    );
    if info.protocol_version != PROTOCOL_VERSION {
        return Err(SessionError::Fatal(format!(
            "unsupported OTA protocol version {} (expected v{PROTOCOL_VERSION})",
            info.protocol_version
        )));
    }
    if image_size > info.max_slot_size {
        return Err(SessionError::Fatal(format!(
            "firmware image ({image_size} bytes) exceeds inactive OTA slot capacity ({} bytes)",
            info.max_slot_size
        )));
    }

    // 3. Subscribe to Control Point notifications before sending START.
    let mut notif_rx = link
        .subscribe_control_point()
        .await
        .map_err(SessionError::Transient)?;

    let started = Instant::now();

    // 4. Send START [0x01, image_size LE, sha256(32)] -> await READY [0x81, resume_offset LE].
    let mut start_buf = [0u8; 37];
    let start_len = ControlCommand::Start {
        image_size,
        sha256: digest,
    }
    .encode(&mut start_buf)
    .expect("START buffer size");
    link.write_control_point(start_buf[..start_len].to_vec())
        .await
        .map_err(|e| SessionError::Transient(format!("sending START: {e}")))?;

    let ready = wait_notification(&mut notif_rx, opts.start_timeout, "READY").await?;
    let resume_offset = match ready {
        ControlNotification::Ready { resume_offset } => resume_offset,
        ControlNotification::Error(code) => return Err(SessionError::Fatal(format_ota_error(code))),
        other => {
            return Err(SessionError::Fatal(format!(
                "expected READY after START, got {other:?}"
            )));
        }
    };
    if resume_offset > image_size {
        return Err(SessionError::Fatal(format!(
            "device returned invalid READY resume_offset {resume_offset} > {image_size}"
        )));
    }
    if resume_offset > 0 {
        eprintln!("Resuming transfer from checkpoint offset {resume_offset} bytes...");
    }

    let chunk_size = opts.chunk_size.clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE);
    let mut offset = resume_offset;
    let mut total_retries: u32 = 0;
    let mut consecutive_retries: u32 = 0;

    // 5. Stream 4 KB CRC-32 windows with instant single-window retry on WINDOW_NAK.
    while offset < image_size {
        let win_end = (offset as usize + WINDOW_SIZE).min(image.len());
        let window = &image[offset as usize..win_end];
        let win_crc = crc32_ieee(window);

        for chunk in window.chunks(chunk_size) {
            // Fail fast if the peripheral already emitted an asynchronous ERROR notification.
            if let Ok(raw) = notif_rx.try_recv() {
                match ControlNotification::decode(&raw) {
                    Ok(ControlNotification::Error(code)) => {
                        return Err(SessionError::Fatal(format_ota_error(code)));
                    }
                    Ok(other) => {
                        return Err(SessionError::Transient(format!(
                            "unexpected notification {other:?} during data stream"
                        )));
                    }
                    Err(_) => {
                        return Err(SessionError::Fatal(format!(
                            "malformed notification during data stream: {}",
                            format_hex(&raw)
                        )));
                    }
                }
            }

            link.write_data_no_rsp(chunk.to_vec()).await.map_err(|e| {
                SessionError::Transient(format!("writing Data chunk at offset {offset}: {e}"))
            })?;

            if !opts.chunk_delay.is_zero() {
                tokio::time::sleep(opts.chunk_delay).await;
            }
        }

        let mut end_buf = [0u8; 11];
        let end_len = ControlCommand::WindowEnd {
            offset,
            len: window.len() as u16,
            crc32: win_crc,
        }
        .encode(&mut end_buf)
        .expect("WINDOW_END buffer size");

        link.write_control_point(end_buf[..end_len].to_vec())
            .await
            .map_err(|e| {
                SessionError::Transient(format!("sending WINDOW_END at offset {offset}: {e}"))
            })?;

        let ack = wait_notification(&mut notif_rx, opts.window_timeout, "CHUNK_ACK").await?;
        match ack {
            ControlNotification::ChunkAck { bytes_written } => {
                if bytes_written < offset || bytes_written > image_size {
                    return Err(SessionError::Fatal(format!(
                        "invalid CHUNK_ACK offset {bytes_written} (current={offset}, total={image_size})"
                    )));
                }
                offset = bytes_written;
                consecutive_retries = 0;

                if opts.show_progress {
                    let pct = (offset as f64 / image_size as f64) * 100.0;
                    let elapsed = started.elapsed().as_secs_f64().max(0.001);
                    let sent_now = offset.saturating_sub(resume_offset) as f64;
                    let kbps = (sent_now / 1024.0) / elapsed;
                    eprint!(
                        "\rUploading: [{pct:5.1}%] {offset}/{image_size} B ({kbps:5.1} KB/s, retries={total_retries})"
                    );
                    let _ = std::io::stderr().flush();
                }
            }
            ControlNotification::WindowNak { expected_offset } => {
                if expected_offset > image_size {
                    return Err(SessionError::Fatal(format!(
                        "invalid WINDOW_NAK expected_offset {expected_offset} > {image_size}"
                    )));
                }
                consecutive_retries += 1;
                total_retries += 1;
                if consecutive_retries > opts.max_window_retries {
                    let mut abort_buf = [0u8; 1];
                    let _ = ControlCommand::Abort.encode(&mut abort_buf);
                    let _ = link.write_control_point(abort_buf.to_vec()).await;
                    return Err(SessionError::Fatal(format!(
                        "exceeded {} consecutive WINDOW_NAK retries at offset {expected_offset}",
                        opts.max_window_retries
                    )));
                }
                offset = expected_offset;
            }
            ControlNotification::Error(code) => {
                return Err(SessionError::Fatal(format_ota_error(code)));
            }
            other => {
                return Err(SessionError::Fatal(format!(
                    "unexpected notification {other:?} after WINDOW_END"
                )));
            }
        }
    }

    if opts.show_progress {
        eprintln!();
    }

    // 6. Send COMMIT [0x02] and await COMMIT_OK [0x83].
    eprintln!("Verifying image on device and committing...");
    let mut commit_buf = [0u8; 1];
    let commit_len = ControlCommand::Commit
        .encode(&mut commit_buf)
        .expect("COMMIT buffer size");
    link.write_control_point(commit_buf[..commit_len].to_vec())
        .await
        .map_err(|e| SessionError::Transient(format!("sending COMMIT: {e}")))?;

    let commit_res = wait_notification(&mut notif_rx, opts.commit_timeout, "COMMIT_OK").await?;
    match commit_res {
        ControlNotification::CommitOk => Ok(FlashOutcome::Updated {
            previous,
            current: None,
            bytes_written: image.len(),
            resume_offset,
            window_retries: total_retries,
            duration: started.elapsed(),
        }),
        ControlNotification::Error(code) => Err(SessionError::Fatal(format_ota_error(code))),
        other => Err(SessionError::Fatal(format!(
            "expected COMMIT_OK after COMMIT, got {other:?}"
        ))),
    }
}

/// Full end-to-end OTA cycle: connect, verify device, stream with retries & resume,
/// commit, wait for reboot, and verify the new Firmware Identity is running.
async fn flash_and_verify<C: OtaConnector>(
    connector: &C,
    image: &[u8],
    digest: [u8; 32],
    opts: &TransferOptions,
) -> Result<FlashOutcome, String> {
    let mut last_err = String::new();
    let max_attempts = opts.max_session_retries.max(1);
    let mut outcome = None;

    for attempt in 1..=max_attempts {
        if attempt > 1 {
            eprintln!(
                "Reconnecting to resume OTA transfer (attempt {attempt}/{max_attempts})..."
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }

        let mut link = match connector.connect().await {
            Ok(l) => l,
            Err(e) => {
                last_err = e;
                eprintln!("Connection attempt {attempt}/{max_attempts} failed: {last_err}");
                continue;
            }
        };

        let result = run_ota_transfer(&mut link, image, digest, opts).await;
        link.disconnect().await;

        match result {
            Ok(res) => {
                outcome = Some(res);
                break;
            }
            Err(SessionError::Fatal(msg)) => return Err(msg),
            Err(SessionError::Transient(msg)) => {
                last_err = msg;
                eprintln!("Transient OTA error (attempt {attempt}/{max_attempts}): {last_err}");
            }
        }
    }

    let outcome = outcome.ok_or_else(|| {
        format!("OTA transfer failed after {max_attempts} session attempt(s): {last_err}")
    })?;

    let (previous, bytes_written, resume_offset, window_retries, duration) = match outcome {
        FlashOutcome::UpToDate { identity } => return Ok(FlashOutcome::UpToDate { identity }),
        FlashOutcome::Updated {
            previous,
            bytes_written,
            resume_offset,
            window_retries,
            duration,
            ..
        } => (previous, bytes_written, resume_offset, window_retries, duration),
        FlashOutcome::RolledBack { .. } => return Ok(outcome),
    };

    if opts.skip_verify {
        return Ok(FlashOutcome::Updated {
            previous,
            current: None,
            bytes_written,
            resume_offset,
            window_retries,
            duration,
        });
    }

    // Wait for ESP32 reboot and BLE startup, then re-read FirmwareIdentity to confirm no rollback.
    if !opts.reboot_wait.is_zero() {
        eprintln!(
            "COMMIT_OK received. Waiting {}s for device reboot...",
            opts.reboot_wait.as_secs()
        );
        tokio::time::sleep(opts.reboot_wait).await;
    }

    let attempts = opts.verify_attempts.max(1);
    let mut post_id: Option<ParsedIdentity> = None;
    let mut verify_err = String::new();

    for attempt in 1..=attempts {
        eprintln!("Verifying running firmware after reboot (attempt {attempt}/{attempts})...");
        match connector.connect().await {
            Ok(mut link) => {
                let id_res = link.read_firmware_identity().await;
                link.disconnect().await;
                match id_res {
                    Ok(Some(id)) => {
                        post_id = Some(id);
                        verify_err.clear();
                        break;
                    }
                    Ok(None) => {
                        eprintln!(
                            "Warning: new firmware does not expose FirmwareIdentity characteristic; skipping SHA-256 verification."
                        );
                        return Ok(FlashOutcome::Updated {
                            previous,
                            current: None,
                            bytes_written,
                            resume_offset,
                            window_retries,
                            duration,
                        });
                    }
                    Err(e) => {
                        verify_err = e;
                    }
                }
            }
            Err(e) => {
                verify_err = e;
            }
        }

        if attempt < attempts && !opts.verify_retry_delay.is_zero() {
            tokio::time::sleep(opts.verify_retry_delay).await;
        }
    }

    let current = post_id.ok_or_else(|| {
        format!("post-reboot verification failed after {attempts} attempt(s): {verify_err}")
    })?;

    if current.sha256 != digest {
        return Ok(FlashOutcome::RolledBack {
            previous,
            current,
            expected_sha256: digest,
        });
    }

    Ok(FlashOutcome::Updated {
        previous,
        current: Some(current),
        bytes_written,
        resume_offset,
        window_retries,
        duration,
    })
}

// ---------------------------------------------------------------------------
// btleplug concrete BLE implementation
// ---------------------------------------------------------------------------

struct BtleLink {
    peripheral: Peripheral,
    control_point: Characteristic,
    data: Characteristic,
    device_info: Characteristic,
    firmware_identity: Option<Characteristic>,
    notif_task: Option<tokio::task::JoinHandle<()>>,
}

impl OtaLink for BtleLink {
    fn read_device_info(&mut self) -> BoxFuture<'_, Result<DeviceInfo, String>> {
        Box::pin(async move {
            let raw = self
                .peripheral
                .read(&self.device_info)
                .await
                .map_err(|e| format!("reading DeviceInfo characteristic: {e}"))?;
            DeviceInfo::decode(&raw).map_err(|_| {
                format!(
                    "malformed DeviceInfo payload ({} bytes: {})",
                    raw.len(),
                    format_hex(&raw)
                )
            })
        })
    }

    fn read_firmware_identity(&mut self) -> BoxFuture<'_, Result<Option<ParsedIdentity>, String>> {
        Box::pin(async move {
            let Some(ref ch) = self.firmware_identity else {
                return Ok(None);
            };
            let raw = self
                .peripheral
                .read(ch)
                .await
                .map_err(|e| format!("reading FirmwareIdentity characteristic: {e}"))?;
            Ok(Some(ParsedIdentity::from_gatt(&raw)?))
        })
    }

    fn subscribe_control_point(
        &mut self,
    ) -> BoxFuture<'_, Result<mpsc::UnboundedReceiver<Vec<u8>>, String>> {
        Box::pin(async move {
            self.peripheral
                .subscribe(&self.control_point)
                .await
                .map_err(|e| format!("subscribing to Control Point notifications: {e}"))?;

            let mut stream = self
                .peripheral
                .notifications()
                .await
                .map_err(|e| format!("opening notification stream: {e}"))?;

            let target_uuid = self.control_point.uuid;
            let (tx, rx) = mpsc::unbounded_channel();
            let handle = tokio::spawn(async move {
                while let Some(notif) = stream.next().await {
                    if notif.uuid == target_uuid && tx.send(notif.value).is_err() {
                        break;
                    }
                }
            });
            self.notif_task = Some(handle);
            Ok(rx)
        })
    }

    fn write_control_point(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.peripheral
                .write(&self.control_point, &data, WriteType::WithResponse)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn write_data_no_rsp(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.peripheral
                .write(&self.data, &data, WriteType::WithoutResponse)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn disconnect(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(handle) = self.notif_task.take() {
                handle.abort();
            }
            let _ = self.peripheral.unsubscribe(&self.control_point).await;
            let _ = self.peripheral.disconnect().await;
        })
    }
}

struct BtleConnector {
    adapter: Adapter,
    target_mac: BDAddr,
    scan_timeout: Duration,
}

impl BtleConnector {
    async fn find_peripheral(&self) -> Result<Peripheral, String> {
        // First check if BlueZ / OS already knows this peripheral.
        if let Some(p) = self.find_cached_peripheral().await? {
            return Ok(p);
        }

        self.adapter
            .start_scan(ScanFilter::default())
            .await
            .map_err(|e| format!("starting BLE scan: {e}"))?;

        let deadline = Instant::now() + self.scan_timeout;
        let mut found = None;
        while Instant::now() < deadline {
            if let Some(p) = self.find_cached_peripheral().await? {
                found = Some(p);
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let _ = self.adapter.stop_scan().await;

        found.ok_or_else(|| {
            format!(
                "device with MAC {} not found within {}s scan",
                self.target_mac,
                self.scan_timeout.as_secs()
            )
        })
    }

    async fn find_cached_peripheral(&self) -> Result<Option<Peripheral>, String> {
        let peripherals = self
            .adapter
            .peripherals()
            .await
            .map_err(|e| format!("listing BLE peripherals: {e}"))?;
        for p in peripherals {
            if p.address() == self.target_mac {
                return Ok(Some(p));
            }
            if let Ok(Some(props)) = p.properties().await {
                if props.address == self.target_mac {
                    return Ok(Some(p));
                }
            }
        }
        Ok(None)
    }
}

impl OtaConnector for BtleConnector {
    type Link = BtleLink;

    fn connect(&self) -> BoxFuture<'_, Result<BtleLink, String>> {
        Box::pin(async move {
            let peripheral = self.find_peripheral().await?;

            if !peripheral
                .is_connected()
                .await
                .map_err(|e| format!("checking connection state: {e}"))?
            {
                peripheral
                    .connect()
                    .await
                    .map_err(|e| format!("connecting to {}: {e}", self.target_mac))?;
            }

            if let Err(e) = peripheral.discover_services().await {
                let _ = peripheral.disconnect().await;
                return Err(format!("discovering GATT services: {e}"));
            }

            let svc_uuid = Uuid::parse_str(OTA_SERVICE_UUID_STR).expect("valid OTA service UUID");
            let ctrl_uuid =
                Uuid::parse_str(OTA_CONTROL_POINT_UUID_STR).expect("valid Control Point UUID");
            let data_uuid = Uuid::parse_str(OTA_DATA_UUID_STR).expect("valid Data UUID");
            let info_uuid =
                Uuid::parse_str(OTA_DEVICE_INFO_UUID_STR).expect("valid Device Info UUID");
            let id_uuid = Uuid::parse_str(OTA_FIRMWARE_IDENTITY_UUID_STR)
                .expect("valid Firmware Identity UUID");

            let has_service = peripheral.services().iter().any(|s| s.uuid == svc_uuid);
            if !has_service {
                let _ = peripheral.disconnect().await;
                return Err(format!(
                    "device {} does not expose esp32-ble-ota service ({OTA_SERVICE_UUID_STR})",
                    self.target_mac
                ));
            }

            let chars = peripheral.characteristics();
            let find_char = |u: Uuid, name: &str| -> Result<Characteristic, String> {
                chars
                    .iter()
                    .find(|c| c.uuid == u && c.service_uuid == svc_uuid)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "device {} is missing OTA {name} characteristic ({u})",
                            self.target_mac
                        )
                    })
            };

            let control_point = match find_char(ctrl_uuid, "Control Point") {
                Ok(c) => c,
                Err(e) => {
                    let _ = peripheral.disconnect().await;
                    return Err(e);
                }
            };
            let data = match find_char(data_uuid, "Data") {
                Ok(c) => c,
                Err(e) => {
                    let _ = peripheral.disconnect().await;
                    return Err(e);
                }
            };
            let device_info = match find_char(info_uuid, "Device Info") {
                Ok(c) => c,
                Err(e) => {
                    let _ = peripheral.disconnect().await;
                    return Err(e);
                }
            };
            let firmware_identity = chars
                .iter()
                .find(|c| c.uuid == id_uuid && c.service_uuid == svc_uuid)
                .cloned();

            Ok(BtleLink {
                peripheral,
                control_point,
                data,
                device_info,
                firmware_identity,
                notif_task: None,
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Entry Point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();

    let target_mac = parse_mac(&cli.mac)?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&cli.chunk_size) {
        return Err(format!(
            "--chunk-size must be in {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE} (got {})",
            cli.chunk_size
        ));
    }

    // 1. Read & locally validate ESP-IDF firmware binary before touching BLE.
    let image = std::fs::read(&cli.firmware)
        .map_err(|e| format!("reading '{}': {e}", cli.firmware.display()))?;
    let (summary, digest) = validate_local_firmware(&image)?;
    eprintln!(
        "Firmware image:  {} ({} bytes, {} [chip_id=0x{:04x}], {} segments, hash_appended={})",
        cli.firmware.display(),
        summary.total_len,
        chip_name(summary.chip_id),
        summary.chip_id,
        summary.segment_count,
        summary.hash_appended
    );
    eprintln!("Image SHA-256:   {}", format_hex(&digest));
    eprintln!("Target MAC:      {target_mac}");

    // 2. Initialize host BLE adapter.
    let manager = Manager::new()
        .await
        .map_err(|e| format!("initializing BLE manager: {e}"))?;
    let adapters = manager
        .adapters()
        .await
        .map_err(|e| format!("listing BLE adapters: {e}"))?;
    let adapter = adapters.into_iter().nth(cli.adapter).ok_or_else(|| {
        format!(
            "BLE adapter index {} not found (is Bluetooth powered on?)",
            cli.adapter
        )
    })?;

    let connector = BtleConnector {
        adapter,
        target_mac,
        scan_timeout: Duration::from_secs(cli.scan_timeout),
    };

    let opts = TransferOptions {
        force: cli.force,
        skip_verify: cli.skip_verify,
        reboot_wait: Duration::from_secs(cli.reboot_wait),
        verify_attempts: cli.verify_attempts,
        verify_retry_delay: Duration::from_secs(3),
        max_window_retries: cli.max_window_retries,
        max_session_retries: cli.max_session_retries,
        chunk_size: cli.chunk_size,
        chunk_delay: Duration::from_millis(cli.chunk_delay_ms),
        start_timeout: DEFAULT_START_TIMEOUT,
        window_timeout: DEFAULT_WINDOW_TIMEOUT,
        commit_timeout: DEFAULT_COMMIT_TIMEOUT,
        show_progress: true,
    };

    match flash_and_verify(&connector, &image, digest, &opts).await? {
        FlashOutcome::UpToDate { identity } => {
            println!(
                "UP TO DATE: {} is already running {} ({})",
                target_mac,
                identity.firmware_name,
                short_hex(&identity.sha256)
            );
            Ok(())
        }
        FlashOutcome::Updated {
            previous,
            current,
            bytes_written,
            resume_offset,
            window_retries,
            duration,
        } => {
            let secs = duration.as_secs_f64().max(0.001);
            let sent = bytes_written.saturating_sub(resume_offset as usize);
            let kbps = (sent as f64 / 1024.0) / secs;
            let prev_str = previous
                .as_ref()
                .map(|p| format!("{} ({})", p.firmware_name, short_hex(&p.sha256)))
                .unwrap_or_else(|| "unknown".to_string());
            let cur_str = current
                .as_ref()
                .map(|c| format!("{} ({})", c.firmware_name, short_hex(&c.sha256)))
                .unwrap_or_else(|| format!("unverified ({})", short_hex(&digest)));
            println!(
                "UPDATED: {target_mac} {prev_str} -> {cur_str} ({bytes_written} B in {secs:.1}s, {kbps:.1} KB/s, retries={window_retries})"
            );
            Ok(())
        }
        FlashOutcome::RolledBack {
            current,
            expected_sha256,
            ..
        } => Err(format!(
            "ROLLBACK DETECTED: {target_mac} booted {} ({}) instead of expected {}",
            current.firmware_name,
            short_hex(&current.sha256),
            short_hex(&expected_sha256)
        )),
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use esp32_ble_ota::OtaSlot;
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex};

    /// Build a minimal valid ESP-IDF application binary with XOR checksum & SHA-256 trailer.
    fn make_valid_esp_image(chip: u16, payload: &[u8]) -> Vec<u8> {
        let mut img = Vec::new();
        // 24-byte esp_image_header_t
        let mut hdr = [0u8; 24];
        hdr[0] = 0xE9; // magic
        hdr[1] = 1; // 1 segment
        hdr[2] = 2; // DIO
        hdr[3] = 0x30; // 8MB / 80MHz
        hdr[4..8].copy_from_slice(&0x4200_0020u32.to_le_bytes()); // entry
        hdr[12..14].copy_from_slice(&chip.to_le_bytes());
        hdr[23] = 1; // hash_appended = true
        img.extend_from_slice(&hdr);

        // 8-byte segment header + payload
        img.extend_from_slice(&0x4200_0020u32.to_le_bytes());
        img.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        img.extend_from_slice(payload);

        // Pad so (len + 1) is 16-byte aligned, then append XOR checksum byte.
        let mut xor = 0xEFu8;
        for &b in payload {
            xor ^= b;
        }
        while (img.len() + 1) % 16 != 0 {
            img.push(0);
        }
        img.push(xor);

        // Append 32-byte SHA-256 of body.
        let body_hash: [u8; 32] = Sha256::digest(&img).into();
        img.extend_from_slice(&body_hash);
        img
    }

    #[derive(Clone)]
    struct MockDeviceState {
        info: DeviceInfo,
        pre_identity: Option<ParsedIdentity>,
        post_identity: Option<ParsedIdentity>,
        resume_offset: u32,
        nak_once_at: Option<u32>,
        nak_forever_at: Option<u32>,
        committed: bool,
        received: Vec<u8>,
        window_buf: Vec<u8>,
        expected_size: u32,
        nak_count: u32,
    }

    struct MockConnector {
        state: Arc<Mutex<MockDeviceState>>,
    }

    struct MockLink {
        state: Arc<Mutex<MockDeviceState>>,
        notif_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    }

    impl MockLink {
        fn send_notif(&self, n: ControlNotification) {
            if let Some(ref tx) = self.notif_tx {
                let mut buf = [0u8; 5];
                let len = n.encode(&mut buf);
                let _ = tx.send(buf[..len].to_vec());
            }
        }
    }

    impl OtaLink for MockLink {
        fn read_device_info(&mut self) -> BoxFuture<'_, Result<DeviceInfo, String>> {
            let info = self.state.lock().unwrap().info;
            Box::pin(async move { Ok(info) })
        }

        fn read_firmware_identity(
            &mut self,
        ) -> BoxFuture<'_, Result<Option<ParsedIdentity>, String>> {
            let id = {
                let st = self.state.lock().unwrap();
                if st.committed {
                    st.post_identity.clone()
                } else {
                    st.pre_identity.clone()
                }
            };
            Box::pin(async move { Ok(id) })
        }

        fn subscribe_control_point(
            &mut self,
        ) -> BoxFuture<'_, Result<mpsc::UnboundedReceiver<Vec<u8>>, String>> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.notif_tx = Some(tx);
            Box::pin(async move { Ok(rx) })
        }

        fn write_control_point(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>> {
            let cmd = ControlCommand::decode(&data).expect("valid command");
            match cmd {
                ControlCommand::Start { image_size, .. } => {
                    let resume = {
                        let mut st = self.state.lock().unwrap();
                        st.expected_size = image_size;
                        st.window_buf.clear();
                        st.resume_offset
                    };
                    self.send_notif(ControlNotification::Ready {
                        resume_offset: resume,
                    });
                }
                ControlCommand::WindowEnd { offset, len, crc32 } => {
                    let notif = {
                        let mut st = self.state.lock().unwrap();
                        if st.nak_forever_at == Some(offset) {
                            st.window_buf.clear();
                            st.nak_count += 1;
                            ControlNotification::WindowNak {
                                expected_offset: offset,
                            }
                        } else if st.nak_once_at == Some(offset) {
                            st.nak_once_at = None;
                            st.window_buf.clear();
                            st.nak_count += 1;
                            ControlNotification::WindowNak {
                                expected_offset: offset,
                            }
                        } else if st.window_buf.len() == len as usize
                            && crc32_ieee(&st.window_buf) == crc32
                        {
                            if st.received.len() < offset as usize + len as usize {
                                st.received.resize(offset as usize + len as usize, 0);
                            }
                            let buf = std::mem::take(&mut st.window_buf);
                            st.received[offset as usize..offset as usize + len as usize]
                                .copy_from_slice(&buf);
                            ControlNotification::ChunkAck {
                                bytes_written: offset + len as u32,
                            }
                        } else {
                            st.window_buf.clear();
                            ControlNotification::WindowNak {
                                expected_offset: offset,
                            }
                        }
                    };
                    self.send_notif(notif);
                }
                ControlCommand::Commit => {
                    {
                        let mut st = self.state.lock().unwrap();
                        st.committed = true;
                    }
                    self.send_notif(ControlNotification::CommitOk);
                }
                ControlCommand::Abort => {
                    self.send_notif(ControlNotification::Error(OtaErrorCode::Aborted));
                }
            }
            Box::pin(async move { Ok(()) })
        }

        fn write_data_no_rsp(&mut self, data: Vec<u8>) -> BoxFuture<'_, Result<(), String>> {
            self.state.lock().unwrap().window_buf.extend_from_slice(&data);
            Box::pin(async move { Ok(()) })
        }

        fn disconnect(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {})
        }
    }

    impl OtaConnector for MockConnector {
        type Link = MockLink;

        fn connect(&self) -> BoxFuture<'_, Result<MockLink, String>> {
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                Ok(MockLink {
                    state,
                    notif_tx: None,
                })
            })
        }
    }

    fn fast_opts() -> TransferOptions {
        TransferOptions {
            force: false,
            skip_verify: false,
            reboot_wait: Duration::ZERO,
            verify_attempts: 2,
            verify_retry_delay: Duration::ZERO,
            max_window_retries: 3,
            max_session_retries: 2,
            chunk_size: 244,
            chunk_delay: Duration::ZERO,
            start_timeout: Duration::from_secs(2),
            window_timeout: Duration::from_secs(2),
            commit_timeout: Duration::from_secs(2),
            show_progress: false,
        }
    }

    #[test]
    fn parse_mac_accepts_colons_and_dashes() {
        let a = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        let b = parse_mac("AA-BB-CC-DD-EE-FF").unwrap();
        assert_eq!(a, b);
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_mac("AA:BB:CC:DD:EE").is_err());
    }

    #[test]
    fn local_firmware_validation_checks_image_integrity() {
        let mut img = make_valid_esp_image(chip_id::ESP32C6, &[0x55; 256]);
        let (summary, digest) = validate_local_firmware(&img).unwrap();
        assert_eq!(summary.chip_id, chip_id::ESP32C6);
        assert_eq!(summary.total_len as usize, img.len());
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&img)));

        // Corrupt a payload byte -> must fail local validation.
        img[40] ^= 0xFF;
        assert!(validate_local_firmware(&img).is_err());
    }

    #[tokio::test]
    async fn short_circuits_when_device_is_already_up_to_date() {
        let img = make_valid_esp_image(chip_id::ESP32C3, &[0x11; 1024]);
        let (_, digest) = validate_local_firmware(&img).unwrap();
        let state = Arc::new(Mutex::new(MockDeviceState {
            info: DeviceInfo::new(OtaSlot::Slot0, 1024 * 1024),
            pre_identity: Some(ParsedIdentity {
                firmware_name: "app".into(),
                sha256: digest,
            }),
            post_identity: None,
            resume_offset: 0,
            nak_once_at: None,
            nak_forever_at: None,
            committed: false,
            received: Vec::new(),
            window_buf: Vec::new(),
            expected_size: 0,
            nak_count: 0,
        }));
        let conn = MockConnector { state };
        let res = flash_and_verify(&conn, &img, digest, &fast_opts())
            .await
            .unwrap();
        assert!(matches!(res, FlashOutcome::UpToDate { .. }));
    }

    #[tokio::test]
    async fn retries_window_nak_resumes_and_verifies_post_reboot_identity() {
        let img = make_valid_esp_image(chip_id::ESP32C6, &[0xAB; 9000]);
        let (_, digest) = validate_local_firmware(&img).unwrap();
        let state = Arc::new(Mutex::new(MockDeviceState {
            info: DeviceInfo::new(OtaSlot::Slot0, 1024 * 1024),
            pre_identity: Some(ParsedIdentity {
                firmware_name: "ble-ota-bootstrap".into(),
                sha256: [0x01; 32],
            }),
            post_identity: Some(ParsedIdentity {
                firmware_name: "custom-app".into(),
                sha256: digest,
            }),
            resume_offset: 4096,
            nak_once_at: Some(4096),
            nak_forever_at: None,
            committed: false,
            received: img[..4096].to_vec(),
            window_buf: Vec::new(),
            expected_size: 0,
            nak_count: 0,
        }));
        let conn = MockConnector {
            state: Arc::clone(&state),
        };
        let res = flash_and_verify(&conn, &img, digest, &fast_opts())
            .await
            .unwrap();
        match res {
            FlashOutcome::Updated {
                current: Some(cur),
                resume_offset,
                window_retries,
                ..
            } => {
                assert_eq!(cur.sha256, digest);
                assert_eq!(cur.firmware_name, "custom-app");
                assert_eq!(resume_offset, 4096);
                assert_eq!(window_retries, 1);
            }
            other => panic!("expected Updated, got {other:?}"),
        }
        assert_eq!(state.lock().unwrap().received, img);
    }

    #[tokio::test]
    async fn detects_bootloader_rollback_after_reboot() {
        let img = make_valid_esp_image(chip_id::ESP32C3, &[0x42; 5000]);
        let (_, digest) = validate_local_firmware(&img).unwrap();
        let old_sha = [0x99; 32];
        let state = Arc::new(Mutex::new(MockDeviceState {
            info: DeviceInfo::new(OtaSlot::Slot1, 1024 * 1024),
            pre_identity: Some(ParsedIdentity {
                firmware_name: "old-app".into(),
                sha256: old_sha,
            }),
            post_identity: Some(ParsedIdentity {
                firmware_name: "old-app".into(),
                sha256: old_sha,
            }),
            resume_offset: 0,
            nak_once_at: None,
            nak_forever_at: None,
            committed: false,
            received: Vec::new(),
            window_buf: Vec::new(),
            expected_size: 0,
            nak_count: 0,
        }));
        let conn = MockConnector { state };
        let res = flash_and_verify(&conn, &img, digest, &fast_opts())
            .await
            .unwrap();
        assert!(matches!(
            res,
            FlashOutcome::RolledBack {
                current,
                expected_sha256,
                ..
            } if current.sha256 == old_sha && expected_sha256 == digest
        ));
    }

    #[tokio::test]
    async fn aborts_after_exceeding_max_window_retries() {
        let img = make_valid_esp_image(chip_id::ESP32C3, &[0x33; 1024]);
        let (_, digest) = validate_local_firmware(&img).unwrap();
        let state = Arc::new(Mutex::new(MockDeviceState {
            info: DeviceInfo::new(OtaSlot::Slot0, 1024 * 1024),
            pre_identity: None,
            post_identity: None,
            resume_offset: 0,
            nak_once_at: None,
            nak_forever_at: Some(0),
            committed: false,
            received: Vec::new(),
            window_buf: Vec::new(),
            expected_size: 0,
            nak_count: 0,
        }));
        let conn = MockConnector { state };
        let err = flash_and_verify(&conn, &img, digest, &fast_opts())
            .await
            .unwrap_err();
        assert!(err.contains("WINDOW_NAK"), "unexpected error: {err}");
    }
}
