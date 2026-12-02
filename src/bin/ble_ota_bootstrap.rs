//! Standalone minimal BLE OTA bootstrap firmware (`ble-ota-bootstrap`).
//!
//! Flashed **once over USB** alongside `partitions.csv` onto new ESP32 boards. Contains no
//! application logic and no BTHome advertising: it emits only a standard connectable BLE
//! advertisement exposing the OTA GATT service (`ESP32-BLE-OTA`) and waits to receive its first
//! application firmware over BLE from a bonded central client.
//!
//! ## Reference Board Pinout (ESP32-C3 Super Mini)
//!
//! - `BOOT` Button: `GPIO9` (internal pull-up, active low; monitored only after startup completes)
//! - Status LED: `GPIO8` (active low on ESP32-C3 Super Mini)
//! - All other GPIOs remain unconfigured (high-impedance input) so downstream board wiring is
//!   never disturbed during initial bootstrap.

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
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::timer::timg::TimerGroup;
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use log::{info, warn};
use static_cell::StaticCell;
use trouble_host::prelude::*;

use esp32_ble_ota::esp_flash::{
    EspBleTransport, EspOtaFlashBackend, SharedFlash, mark_running_firmware_valid,
    new_shared_flash, software_reset,
};
use esp32_ble_ota::{
    BOOTSTRAP_DEVICE_NAME, BOOTSTRAP_FIRMWARE_NAME, BondStore, ConnectionAuthOutcome,
    ExtendedAdvertisementPair, FirmwareIdentity, GattDispatchOutcome, MAX_BONDS, OtaEngine,
    OtaEngineConfig, OtaGattHandler, OtaService, OtaState, OtaStateChannel, PairingConfig,
    PairingController, REGION_BOND_STORE, monitor_boot_button,
};

esp_app_desc!();

/// Maximum concurrent BLE connections supported by the minimal bootstrap firmware.
const CONNECTIONS_MAX: usize = 1;
/// Maximum L2CAP channels (ATT + SMP).
const L2CAP_CHANNELS_MAX: usize = 2;
/// Two BLE 5 Extended Advertising sets: Set 0 connectable (`AUX_ADV_IND`), Set 1 scannable (`AUX_SCAN_RSP`).
const ADV_SETS_MAX: usize = 2;

static FLASH: StaticCell<SharedFlash<'static>> = StaticCell::new();
static RESOURCES: StaticCell<
    HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX, ADV_SETS_MAX, MAX_BONDS>,
> = StaticCell::new();
static OTA_STATE: OtaStateChannel<4> = OtaStateChannel::new();
static PAIRING: PairingController = PairingController::new(PairingConfig {
    startup_guard: Duration::from_millis(500),
    debounce: Duration::from_millis(50),
    pairing_press: Duration::from_secs(3),
    reset_press: Duration::from_secs(10),
    pairing_window: Duration::from_secs(45),
});

/// Minimal GATT server containing only the standard GAP service and [`OtaService`].
#[gatt_server]
struct BootstrapGattServer {
    ota: OtaService,
}

#[embassy_executor::task]
async fn boot_button_task(button: Input<'static>) {
    monitor_boot_button(button, &PAIRING, &OTA_STATE).await;
}

#[embassy_executor::task]
async fn pairing_window_task() {
    PAIRING.run_window_expiration(&OTA_STATE).await;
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
            match current {
                OtaState::PairingOpen => {
                    info!("BOOT long-press detected -> PairingOpen (45s window)");
                }
                OtaState::Idle => {
                    info!("OTA state -> Idle (Locked)");
                }
                other => {
                    info!("OTA state -> {:?}", other);
                }
            }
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
            OtaState::PairingOpen => {
                // Distinct 2 Hz blink while pairing window is open.
                set_on(&mut led, true);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(250)), rx.changed()).await
                {
                    current = next;
                    continue;
                }
                set_on(&mut led, false);
                if let Either::Second(next) =
                    select(Timer::after(Duration::from_millis(250)), rx.changed()).await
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

    // 72 KB internal RAM heap for esp-radio BLE controller + trouble-host.
    esp_alloc::heap_allocator!(size: 72 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    info!("ble-ota-bootstrap starting ({})", BOOTSTRAP_DEVICE_NAME);

    // Configure ONLY the board BOOT button and optional status LED; leave all other GPIOs in
    // their default high-impedance input state so downstream wiring is never disturbed.
    let (boot_button, status_led, led_active_low) = {
        #[cfg(feature = "esp32s3")]
        {
            let boot = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));
            let led = Output::new(peripherals.GPIO48, Level::Low, OutputConfig::default());
            (boot, led, false)
        }
        #[cfg(not(feature = "esp32s3"))]
        {
            // ESP32-C3 Super Mini default (also standard on C6/C2/H2):
            // GPIO9 = BOOT (internal pull-up, active low), GPIO8 = Status LED (active low).
            let boot = Input::new(peripherals.GPIO9, InputConfig::default().with_pull(Pull::Up));
            let led = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
            (boot, led, true)
        }
    };

    spawner.spawn(boot_button_task(boot_button).unwrap());
    spawner.spawn(pairing_window_task().unwrap());
    spawner.spawn(status_led_task(status_led, led_active_low).unwrap());

    // Initialize shared SPI Flash peripheral and confirm running slot if pending verification.
    let shared_flash: &'static SharedFlash<'static> =
        FLASH.init(new_shared_flash(FlashStorage::new(peripherals.FLASH)));
    if let Err(err) = mark_running_firmware_valid(shared_flash).await {
        warn!("Could not mark running firmware valid: {:?}", err);
    }

    // Load up to 32 persisted peer bonds from the isolated `bond_store` partition.
    let mut bond_store = BondStore::new(REGION_BOND_STORE);
    {
        let mut guard = shared_flash.lock().await;
        match bond_store.load(&mut *guard) {
            Ok(count) => info!("Loaded {} persisted BLE bonds from bond_store", count),
            Err(err) => warn!("Failed to load bond_store: {:?}", err),
        }
    }

    // Initialize OTA Flash backend, compute exact running-partition SHA-256, and create GATT handler.
    let backend = EspOtaFlashBackend::new(shared_flash)
        .await
        .expect("valid ESP-IDF partition table with ota_0, ota_1, and otadata");
    let (img_len, active_sha256) = backend
        .compute_active_firmware_sha256()
        .await
        .unwrap_or((0, [0u8; 32]));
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

    // Use the ESP32 controller's factory-burned Public BD_ADDR (read via HCI ReadBdAddr) so
    // ble-ota-bootstrap and all downstream firmwares share the exact same canonical BLE identity.
    let stack = trouble_host::new(controller, resources)
        .set_io_capabilities(IoCapabilities::NoInputNoOutput)
        .build();

    let synced = bond_store.sync_to_stack(&stack);
    info!("Synchronized {} bonds into trouble-host security manager", synced);

    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    let server = BootstrapGattServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: BOOTSTRAP_DEVICE_NAME,
        appearance: &appearance::UNKNOWN,
    }))
    .expect("bootstrap GATT server initialization failed");

    let ext_adv = ExtendedAdvertisementPair::build_bootstrap(&fw_identity)
        .expect("bootstrap extended advertising data fits 251 bytes");

    let ble_host_fut = async {
        loop {
            if let Err(err) = runner.run().await {
                warn!("BLE runner error: {:?}", err);
            }
        }
    };

    let ota_loop_fut = async {
        // Give runner.run() a moment to complete initial HCI setup & resolving-list sync
        // while zero advertising sets are active.
        Timer::after(Duration::from_millis(100)).await;

        loop {
            // Apply any pending >= 10 s bond reset request before advertising.
            if PAIRING.take_bond_reset_request() {
                perform_bond_reset(shared_flash, &mut bond_store, &stack).await;
            }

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

            info!("Advertising as {} (bonds={})", BOOTSTRAP_DEVICE_NAME, bond_store.len());

            // Accept incoming connection OR immediately service a >= 10 s bond reset while idle.
            let conn = match select(advertiser.accept(), PAIRING.wait_bond_reset()).await {
                Either::First(Ok(conn)) => {
                    // Stop any remaining non-connectable extended advertising set (Set 1)
                    // immediately so controller resolving-list updates during pairing never hit
                    // HCI Command Disallowed (0x0C).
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
                    let _ = stack
                        .command(bt_hci::cmd::le::LeSetExtAdvEnable::new(false, &[]))
                        .await;
                    perform_bond_reset(shared_flash, &mut bond_store, &stack).await;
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

            // Host-level bond enforcement (Locked rejects unbonded peers; PairingOpen allows bonding).
            match ota_handler
                .on_connect(&gatt_conn, &stack, &bond_store, &PAIRING, Instant::now())
                .await
            {
                ConnectionAuthOutcome::Authorized(auth) => {
                    info!("Peer connected and authorized: {:?}", auth);
                }
                ConnectionAuthOutcome::RejectedAndDisconnected => {
                    info!("Rejected unbonded peer while Locked");
                    continue;
                }
            }

            // Connection event loop.
            let mut should_reboot = false;
            loop {
                match select(
                    gatt_conn.next(),
                    select(
                        Timer::after(Duration::from_secs(1)),
                        PAIRING.wait_bond_reset(),
                    ),
                )
                .await
                {
                    Either::First(GattConnectionEvent::Disconnected { reason }) => {
                        info!("Disconnected: {:?}", reason);
                        ota_handler.on_disconnect(&OTA_STATE);
                        break;
                    }
                    Either::First(GattConnectionEvent::PairingComplete { bond, .. }) => {
                        let mut guard = shared_flash.lock().await;
                        match ota_handler.on_pairing_complete(
                            bond,
                            &mut *guard,
                            &mut bond_store,
                            &PAIRING,
                            &OTA_STATE,
                        ) {
                            Ok(true) => {
                                info!("Persisted new peer bond (total={})", bond_store.len());
                            }
                            Ok(false) => {
                                info!("Non-bonded pairing completed");
                            }
                            Err(err) => {
                                warn!("Failed to persist bond: {:?}", err);
                            }
                        }
                    }
                    Either::First(GattConnectionEvent::PairingFailed(err)) => {
                        warn!("Pairing failed: {:?}", err);
                    }
                    Either::First(GattConnectionEvent::BondLost) => {
                        warn!("Peer lost its bond (hold BOOT 3-9s to re-pair, or >=10s to wipe all bonds)");
                    }
                    Either::First(GattConnectionEvent::Encrypted { security_level, bond }) => {
                        info!(
                            "Link encrypted: {:?} (bonded={})",
                            security_level,
                            bond.is_some()
                        );
                    }
                    Either::First(GattConnectionEvent::Gatt { event }) => {
                        if let GattDispatchOutcome::Handled {
                            should_reboot: reboot,
                        } = ota_handler
                            .handle_gatt_event(
                                &server.ota,
                                &gatt_conn,
                                event,
                                &bond_store,
                                &OTA_STATE,
                            )
                            .await
                        {
                            if reboot {
                                should_reboot = true;
                                break;
                            }
                        }
                    }
                    Either::First(_) => {}
                    Either::Second(Either::First(())) => {
                        ota_handler
                            .poll_timeout(&server.ota, &gatt_conn, &OTA_STATE)
                            .await;
                    }
                    Either::Second(Either::Second(())) => {
                        // Very long press (>= 10 s): disconnect active peer and wipe all bonds.
                        ota_handler.on_disconnect(&OTA_STATE);
                        gatt_conn.raw().disconnect();
                        perform_bond_reset(shared_flash, &mut bond_store, &stack).await;
                        break;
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

async fn perform_bond_reset<C: Controller, P: PacketPool>(
    shared_flash: &SharedFlash<'_>,
    bond_store: &mut BondStore,
    stack: &Stack<'_, C, P>,
) {
    info!("Bond reset requested (>= 10 s BOOT hold); erasing all stored bonds");
    {
        let mut guard = shared_flash.lock().await;
        if let Err(err) = bond_store.erase_all(&mut *guard) {
            warn!("Failed to erase bond_store: {:?}", err);
        }
    }
    BondStore::clear_stack_bonds(stack);
    PAIRING.close_pairing();
    OTA_STATE.set(OtaState::Idle);
}
