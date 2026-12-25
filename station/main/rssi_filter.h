#ifndef ATT1_RSSI_FILTER_H
#define ATT1_RSSI_FILTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ATT1_RSSI_WINDOW_MAX 10u
#define ATT1_RSSI_HYSTERESIS_DB 5

typedef enum {
    ATT1_PROFILE_TIGHT     = 0, /* ~ -65 dBm */
    ATT1_PROFILE_CLASSROOM = 1, /* ~ -80 dBm */
    ATT1_PROFILE_HALL      = 2  /* ~ -88 dBm */
} att1_range_profile_t;

typedef enum {
    ATT1_RANGE_OUT_OF_RANGE = 0,
    ATT1_RANGE_IN_RANGE     = 1
} att1_range_state_t;

typedef struct {
    int8_t samples[ATT1_RSSI_WINDOW_MAX];
    size_t window_size;
    size_t count;
    size_t head;
    int8_t connect_threshold;
    att1_range_state_t state;
} att1_rssi_filter_t;

int8_t att1_profile_default_threshold(att1_range_profile_t profile);
void att1_rssi_filter_init(att1_rssi_filter_t *f, size_t window_size, int8_t connect_threshold);
int8_t att1_rssi_filter_push(att1_rssi_filter_t *f, int8_t rssi_dbm);
int8_t att1_rssi_filter_median(const att1_rssi_filter_t *f);
att1_range_state_t att1_rssi_filter_state(const att1_rssi_filter_t *f);

#ifdef __cplusplus
}
#endif

#endif /* ATT1_RSSI_FILTER_H */
