//! Standalone minimal BLE OTA bootstrap firmware (`ble-ota-bootstrap`).
//!
//! Flashed over USB alongside the standard 4 MB ESPHome-compatible `partitions.csv` (or uploaded
//! directly via ESPHome OTA onto an existing ESPHome device). Contains no application logic and
//! no BTHome advertising: it emits an open-access connectable BLE advertisement (`ESP32-BLE-OTA`)
//! exposing the OTA GATT service and waits to receive application firmware over BLE.
//!
//! ## Real Rollback Protection
//! - Arms the hardware watchdog (`TIMG0` MWDT, 20 s) immediately on startup.
//! - Confirms the running OTA slot (`PendingVerify -> Valid`) **only after** Flash, partition
//!   discovery, BLE radio initialization, GATT server setup, and initial BLE advertising succeed.
//! - Keeps feeding a 30 s runtime watchdog in the main advertising and GATT loops.

#![no_std]
#![no_main]

use bt_hci::controller::ExternalController;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant, Timer};
use esp_alloc as _;
use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::time::Duration as HalDuration;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use log::{info, warn};
use static_cell::StaticCell;
use trouble_host::prelude::*;

use esp32_ble_ota::esp_flash::{
    EspBleTransport, EspOtaFlashBackend, SharedFlash, mark_running_firmware_valid,
    new_shared_flash, running_ota_state, software_reset,
};
use esp32_ble_ota::{
    BOOTSTRAP_DEVICE_NAME, BOOTSTRAP_FIRMWARE_NAME, ExtendedAdvertisementPair, FirmwareIdentity,
    GattDispatchOutcome, OtaEngine, OtaEngineConfig, OtaGattHandler, OtaService, OtaState,
    OtaStateChannel,
};

esp_app_desc!();

/// Maximum concurrent BLE connections supported by the minimal bootstrap firmware.
const CONNECTIONS_MAX: usize = 1;
/// Maximum L2CAP channels (ATT).
const L2CAP_CHANNELS_MAX: usize = 2;
/// Two BLE 5 Extended Advertising sets: Set 0 legacy connectable (`ADV_IND` + `SCAN_RSP`),
/// Set 1 extended scannable (`AUX_SCAN_RSP`).
const ADV_SETS_MAX: usize = 2;

static FLASH: StaticCell<SharedFlash<'static>> = StaticCell::new();
static RESOURCES: StaticCell<
    HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX, ADV_SETS_MAX>,
> = StaticCell::new();
static OTA_STATE: OtaStateChannel<4> = OtaStateChannel::new();

/// Minimal GATT server containing only the standard GAP service and [`OtaService`].
#[gatt_server]
struct BootstrapGattServer {
    ota: OtaService,
}

/// Drive the onboard status LED (active-low on ESP32-C3 Super Mini) according to [`OtaState`].
#[embassy_executor::task]
async fn status_led_task(mut led: Output<'static>, active_low: bool) {
    let set_on = |pin: &mut Output<'static>, on: bool| {
        let level = match (on, active_low) {
            (true, true) | (false, false) => Level::Low,
            (true, false) | (false, true) => Level::High,
        };
        pin.set_level(level);
    };

    let Some(mut rx) = OTA_STATE.receiver() else {
        return;
    };

    let mut current = OTA_STATE.get();
    let mut last_logged = current;
    loop {
        if current != last_logged {
            info!("OTA state -> {:?}", current);
            last_logged = current;
        }
        match current {
            OtaState::Idle => {
                // Brief heartbeat pulse every 2 s.
                set_on(&mut led, true);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(50)), rx.changed()).await
                {
                    current = next;
                    continue;
                }
                set_on(&mut led, false);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(1950)), rx.changed()).await
                {
                    current = next;
                }
            }
            OtaState::ErasingTarget => {
                // Fast 5 Hz blink while erasing inactive Flash slot.
                set_on(&mut led, true);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(100)), rx.changed()).await
                {
                    current = next;
                    continue;
                }
                set_on(&mut led, false);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(100)), rx.changed()).await
                {
                    current = next;
                }
            }
            OtaState::Transferring => {
                // Rapid 10 Hz blink while streaming 4 KB firmware windows.
                set_on(&mut led, true);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(50)), rx.changed()).await
                {
                    current = next;
                    continue;
                }
                set_on(&mut led, false);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(50)), rx.changed()).await
                {
                    current = next;
                }
            }
            OtaState::Rebooting => {
                // Solid ON while flushing COMMIT_OK and resetting.
                set_on(&mut led, true);
                current = rx.changed().await;
            }
        }
    }
}

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    esp_println::logger::init_logger_from_env();

    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Arm hardware watchdog early (20 s boot budget) so any crash or deadlock during startup
    // resets the chip before firmware confirmation, letting a rollback-enabled bootloader revert.
    let mut timg0 = TimerGroup::new(peripherals.TIMG0);
    timg0.wdt.set_timeout(MwdtStage::Stage0, HalDuration::from_secs(20));
    timg0.wdt.enable();
    timg0.wdt.feed();

    // 72 KB internal RAM heap for esp-radio BLE controller + trouble-host.
    esp_alloc::heap_allocator!(size: 72 * 1024);

    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    info!("ble-ota-bootstrap starting ({})", BOOTSTRAP_DEVICE_NAME);

    // Configure ONLY the onboard status LED; leave all other GPIOs unconfigured.
    let (status_led, led_active_low) = {
        #[cfg(feature = "esp32s3")]
        {
            let led = Output::new(peripherals.GPIO48, Level::Low, OutputConfig::default());
            (led, false)
        }
        #[cfg(not(feature = "esp32s3"))]
        {
            let led = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
            (led, true)
        }
    };
    spawner.spawn(status_led_task(status_led, led_active_low).unwrap());

    // Initialize shared SPI Flash peripheral and dynamically discover ota_0, ota_1, and otadata.
    let shared_flash: &'static SharedFlash<'static> =
        FLASH.init(new_shared_flash(FlashStorage::new(peripherals.FLASH)));

    if let Ok(ota_state) = running_ota_state(shared_flash).await {
        info!("Boot OTA state: {:?}", ota_state);
    }

    let backend = EspOtaFlashBackend::new(shared_flash)
        .await
        .expect("valid ESP-IDF partition table with ota_0, ota_1, and otadata");
    timg0.wdt.feed();

    let (img_len, active_sha256) = backend
        .compute_active_firmware_sha256()
        .await
        .unwrap_or((0, [0u8; 32]));
    timg0.wdt.feed();

    let fw_identity = FirmwareIdentity::new(BOOTSTRAP_FIRMWARE_NAME, active_sha256)
        .expect("valid bootstrap firmware name");
    info!(
        "Active firmware: {} ({} bytes, sha256={:?})",
        fw_identity.firmware_name(),
        img_len,
        core::str::from_utf8(&fw_identity.short_sha256_hex()).unwrap_or("????????")
    );
    let mut ota_handler = OtaGattHandler::with_identity(
        OtaEngine::new(backend, OtaEngineConfig::default()),
        fw_identity.clone(),
    );

    // Initialize BLE controller in BLE-only mode (wrapped in EspBleTransport for BLE 5 ExtAdv).
    let transport = EspBleTransport::new(
        BleConnector::new(peripherals.BT, Default::default())
            .expect("BLE radio initialization failed"),
    );
    let controller = ExternalController::<_, 20>::new(transport);
    let resources = RESOURCES.init(HostResources::new());

    let stack = trouble_host::new(controller, resources).build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    let server = BootstrapGattServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: BOOTSTRAP_DEVICE_NAME,
        appearance: &appearance::UNKNOWN,
    }))
    .expect("bootstrap GATT server initialization failed");

    let ext_adv = ExtendedAdvertisementPair::build_bootstrap(&fw_identity)
        .expect("bootstrap extended advertising data fits 251 bytes");

    let mut wdt = timg0.wdt;
    wdt.feed();

    let ble_host_fut = async {
        loop {
            if let Err(err) = runner.run().await {
                warn!("BLE runner error: {:?}", err);
            }
        }
    };

    let ota_loop_fut = async {
        // Give runner.run() a moment to complete initial HCI setup.
        Timer::after(Duration::from_millis(100)).await;
        wdt.feed();

        let mut firmware_confirmed = false;

        loop {
            wdt.feed();

            let adv_params = AdvertisementParameters::default();
            let sets = ext_adv.as_advertisement_sets(adv_params);
            let mut handles = AdvertisementSet::handles(&sets);
            let advertiser = match peripheral.advertise_ext(&sets, &mut handles).await {
                Ok(a) => a,
                Err(err) => {
                    warn!("Extended advertise error: {:?}", err);
                    Timer::after(Duration::from_millis(250)).await;
                    continue;
                }
            };

            // Confirm running OTA slot ONLY AFTER Flash, BLE radio, GATT server, and advertising
            // have all come up cleanly.
            if !firmware_confirmed {
                match mark_running_firmware_valid(shared_flash).await {
                    Ok(true) => info!("Confirmed newly OTA-flashed firmware as Valid"),
                    Ok(false) => {}
                    Err(err) => warn!("Could not mark running firmware valid: {:?}", err),
                }
                wdt.set_timeout(MwdtStage::Stage0, HalDuration::from_secs(30));
                wdt.feed();
                firmware_confirmed = true;
            }

            info!("Advertising as {} (open access)", BOOTSTRAP_DEVICE_NAME);

            // Wait for a central connection while periodically feeding the watchdog.
            let conn = match select(advertiser.accept(), Timer::after(Duration::from_secs(10))).await
            {
                Either::First(Ok(conn)) => {
                    // Stop Set 1 (scannable extended adv) while connected.
                    let _ = stack
                        .command(bt_hci::cmd::le::LeSetExtAdvEnable::new(false, &[]))
                        .await;
                    conn
                }
                Either::First(Err(err)) => {
                    warn!("Accept error: {:?}", err);
                    continue;
                }
                Either::Second(()) => {
                    // Periodic watchdog feed tick while idle/advertising.
                    continue;
                }
            };

            let gatt_conn = match conn.with_attribute_server(&server) {
                Ok(c) => c,
                Err(err) => {
                    warn!("GATT server attach error: {:?}", err);
                    continue;
                }
            };

            // Open access: immediately negotiate BLE 4.2+ DLE (251 octets) for high-throughput OTA.
            ota_handler.on_connect(&gatt_conn, &stack).await;
            info!("Peer connected (DLE requested)");

            // Connection event loop with persistent 1 s tick deadline (never starved by rapid GATT).
            let mut should_reboot = false;
            let mut next_tick = Instant::now() + Duration::from_secs(1);
            loop {
                match select(gatt_conn.next(), Timer::at(next_tick)).await {
                    Either::First(GattConnectionEvent::Disconnected { reason }) => {
                        info!("Disconnected: {:?}", reason);
                        ota_handler.on_disconnect(&OTA_STATE);
                        break;
                    }
                    Either::First(GattConnectionEvent::Gatt { event }) => {
                        wdt.feed();
                        if let GattDispatchOutcome::Handled {
                            should_reboot: reboot,
                        } = ota_handler
                            .handle_gatt_event(&server.ota, &gatt_conn, event, &OTA_STATE)
                            .await
                        {
                            if reboot {
                                should_reboot = true;
                                break;
                            }
                        }
                    }
                    Either::First(_) => {}
                    Either::Second(()) => {
                        wdt.feed();
                        ota_handler
                            .poll_timeout(&server.ota, &gatt_conn, &OTA_STATE)
                            .await;
                        next_tick = Instant::now() + Duration::from_secs(1);
                    }
                }
            }

            if should_reboot {
                info!("OTA commit verified; flushing BLE link and rebooting into new slot");
                Timer::after(Duration::from_millis(250)).await;
                gatt_conn.raw().disconnect();
                Timer::after(Duration::from_millis(100)).await;
                software_reset();
            }
        }
    };

    embassy_futures::join::join(ble_host_fut, ota_loop_fut).await;
}
