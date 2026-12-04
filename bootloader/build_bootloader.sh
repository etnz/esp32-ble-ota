#!/usr/bin/env bash
set -euo pipefail

# Build a custom ESP-IDF 2nd-stage bootloader with CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y
# for the requested ESP32 chip (default: esp32c3).
#
# Uses local `idf.py` if installed, otherwise falls back to Docker (`espressif/idf:v5.4`).
# Output: bootloader/bootloader-<chip>.bin

CHIP="${1:-esp32c3}"
IDF_IMAGE="${IDF_IMAGE:-espressif/idf:v5.4}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_BIN="${SCRIPT_DIR}/bootloader-${CHIP}.bin"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

cat > "${TMPDIR}/CMakeLists.txt" <<'EOF'
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(ota_rollback_bootloader)
EOF

mkdir -p "${TMPDIR}/main"
cat > "${TMPDIR}/main/CMakeLists.txt" <<'EOF'
idf_component_register(SRCS "stub.c" INCLUDE_DIRS ".")
EOF
cat > "${TMPDIR}/main/stub.c" <<'EOF'
void app_main(void) {}
EOF

cp "${SCRIPT_DIR}/sdkconfig.defaults" "${TMPDIR}/sdkconfig.defaults"

if command -v idf.py >/dev/null 2>&1; then
    echo "Building rollback-enabled bootloader for ${CHIP} using local idf.py..."
    (cd "${TMPDIR}" && idf.py set-target "${CHIP}" && idf.py bootloader)
elif command -v docker >/dev/null 2>&1; then
    echo "Building rollback-enabled bootloader for ${CHIP} using Docker (${IDF_IMAGE})..."
    docker run --rm \
        -v "${TMPDIR}:/project" \
        -w /project \
        "${IDF_IMAGE}" \
        bash -c "idf.py set-target ${CHIP} && idf.py bootloader"
else
    echo "Error: neither idf.py nor docker was found in PATH." >&2
    exit 1
fi

cp "${TMPDIR}/build/bootloader/bootloader.bin" "${OUT_BIN}"
echo "Built rollback-enabled bootloader: ${OUT_BIN}"
echo "Flash with: espflash flash --bootloader ${OUT_BIN} --partition-table partitions.csv <elf>"
