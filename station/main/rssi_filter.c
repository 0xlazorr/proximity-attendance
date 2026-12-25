#include "rssi_filter.h"
#include <string.h>

int8_t att1_profile_default_threshold(att1_range_profile_t profile) {
    switch (profile) {
        case ATT1_PROFILE_TIGHT:
            return -65;
        case ATT1_PROFILE_CLASSROOM:
            return -80;
        case ATT1_PROFILE_HALL:
            return -88;
        default:
            return -80;
    }
}

void att1_rssi_filter_init(att1_rssi_filter_t *f, size_t window_size, int8_t connect_threshold) {
    if (!f) {
        return;
    }
    memset(f, 0, sizeof(*f));
    if (window_size < 1u) {
        window_size = 7u;
    } else if (window_size > ATT1_RSSI_WINDOW_MAX) {
        window_size = ATT1_RSSI_WINDOW_MAX;
    }
    f->window_size = window_size;
    f->connect_threshold = connect_threshold;
    f->state = ATT1_RANGE_OUT_OF_RANGE;
}

int8_t att1_rssi_filter_median(const att1_rssi_filter_t *f) {
    if (!f || f->count == 0u) {
        return -127;
    }
    int8_t sorted[ATT1_RSSI_WINDOW_MAX];
    size_t n = f->count;
    for (size_t i = 0; i < n; ++i) {
        sorted[i] = f->samples[i];
    }
    /* Insertion sort (n <= 10) */
    for (size_t i = 1; i < n; ++i) {
        int8_t key = sorted[i];
        size_t j = i;
        while (j > 0 && sorted[j - 1] > key) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = key;
    }
    if ((n & 1u) == 1u) {
        return sorted[n / 2u];
    }
    int16_t avg = (int16_t)sorted[(n / 2u) - 1u] + (int16_t)sorted[n / 2u];
    return (int8_t)(avg / 2);
}

int8_t att1_rssi_filter_push(att1_rssi_filter_t *f, int8_t rssi_dbm) {
    if (!f) {
        return -127;
    }
    f->samples[f->head] = rssi_dbm;
    f->head = (f->head + 1u) % f->window_size;
    if (f->count < f->window_size) {
        f->count += 1u;
    }
    int8_t med = att1_rssi_filter_median(f);
    int16_t drop_threshold = (int16_t)f->connect_threshold - ATT1_RSSI_HYSTERESIS_DB;

    /* Explicit 2-state hysteresis FSM */
    if (f->state == ATT1_RANGE_OUT_OF_RANGE) {
        if ((int16_t)med >= (int16_t)f->connect_threshold) {
            f->state = ATT1_RANGE_IN_RANGE;
        }
    } else {
        if ((int16_t)med < drop_threshold) {
            f->state = ATT1_RANGE_OUT_OF_RANGE;
        }
    }
    return med;
}

att1_range_state_t att1_rssi_filter_state(const att1_rssi_filter_t *f) {
    return f ? f->state : ATT1_RANGE_OUT_OF_RANGE;
}
