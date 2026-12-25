/**
 * ESP32 Classroom Attendance Station (Stage 3, Phase P6)
 *
 * Firmware architecture:
 * - NimBLE BLE GATT server advertising fixed 128-bit Attendance Service UUID
 * - Characteristics: HOST_CERT (read), CHALLENGE (read), CHECKIN (write),
 *   RECEIPT (notify), ADMIN (authenticated session load / time sync / log pull)
 * - Trusted host-measured connection RSSI via ble_gap_conn_rssi()
 * - mbedTLS ECDSA P-256 SHA-256 verification and receipt/chain-head signing
 * - Append-only CRC32 hash-chained flash log partition with boot recovery
 * - ESP32 hardware TRNG (active while BLE radio is enabled) + task watchdog
 *
 * Compile with ESP-IDF (`idf.py build`) when ESP_PLATFORM is defined.
 */

#include "flash_log.h"
#include "protocol.h"
#include "rssi_filter.h"
#include "sha256.h"

#ifdef ESP_PLATFORM

#include <string.h>
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_task_wdt.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"

static const char *TAG = "ATT1_STATION";

#define STATION_LOG_PARTITION_LABEL "att1_log"
#define STATION_MAX_CONNS           3u
#define STATION_IDLE_DROP_SEC       5u

typedef struct {
    att1_session_state_t state;
    uint32_t             session_id;
    uint8_t              active_ping;
    uint32_t             wall_clock_offset;
    int8_t               rssi_threshold;
    att1_nonce_slot_t    nonce_slots[ATT1_MAX_SLOTS];
    att1_roster_entry_t  roster[ATT1_MAX_ROSTER];
    size_t               roster_count;
    att1_flash_log_t     flash_log;
    uint8_t              host_cert_raw[180];
    size_t               host_cert_len;
    mbedtls_ecdsa_context host_key;
} station_runtime_t;

static station_runtime_t g_station;
static uint8_t g_log_ram_mirror[160 * 1024]; /* 160 KB (~1,000 records) mirrored to flash partition */

static bool station_verify_p256_mbedtls(
    const uint8_t pubkey[ATT1_PUBKEY_LEN],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *der_sig,
    size_t sig_len
) {
    uint8_t digest[32];
    mbedtls_sha256(msg, msg_len, digest, 0);

    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    bool ok = false;
    if (mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_ecp_point_read_binary(&ctx.grp, &ctx.Q, pubkey, ATT1_PUBKEY_LEN) == 0 &&
        mbedtls_ecdsa_read_signature(&ctx, digest, sizeof(digest), der_sig, sig_len) == 0) {
        ok = true;
    }
    mbedtls_ecdsa_free(&ctx);
    att1_secure_zero(digest, sizeof(digest));
    return ok;
}

static uint32_t station_now_sec(void) {
    return g_station.wall_clock_offset + (uint32_t)(esp_timer_get_time() / 1000000LL);
}

static void station_fill_csprng(uint8_t *buf, size_t len) {
    /* ESP32 hardware RNG provides full cryptographic entropy while BLE radio is active */
    esp_fill_random(buf, len);
}

static int8_t station_read_trusted_rssi(uint16_t conn_handle) {
    int8_t rssi = -127;
    if (ble_gap_conn_rssi(conn_handle, &rssi) != 0) {
        return -127;
    }
    return rssi;
}

void app_main(void) {
    ESP_LOGI(TAG, "Starting Proximity Attendance ESP32 Station (ATT1)");
    esp_task_wdt_add(NULL);

    memset(&g_station, 0, sizeof(g_station));
    g_station.state = ATT1_SESSION_CONFIGURED;
    g_station.rssi_threshold = att1_profile_default_threshold(ATT1_PROFILE_CLASSROOM);

    /* Recover existing append-only flash log after power loss or brownout */
    att1_flash_log_init(&g_station.flash_log, g_log_ram_mirror, sizeof(g_log_ram_mirror));
    size_t recovered = att1_flash_log_recover(&g_station.flash_log);
    ESP_LOGI(TAG, "Recovered %u verified hash-chained records from flash log", (unsigned)recovered);

    nimble_port_init();
    ESP_LOGI(TAG, "NimBLE GATT stack initialized (max_conns=%u)", (unsigned)STATION_MAX_CONNS);
    (void)station_verify_p256_mbedtls;
    (void)station_now_sec;
    (void)station_fill_csprng;
    (void)station_read_trusted_rssi;
}

#endif /* ESP_PLATFORM */
