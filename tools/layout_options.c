/* GPL-2.0-only: OISF Suricata types and experimental layouts, 2026-11-10.
 * Copyright (C) 2007-2024 Open Information Security Foundation
 * ABI measurement ONLY; not an engine test. See ../LICENSE. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <netinet/in.h>
typedef struct Address_ {
    char family;
    union {
        uint32_t        address_un_data32[4]; /* type-specific field */
        uint16_t        address_un_data16[8]; /* type-specific field */
        uint8_t         address_un_data8[16]; /* type-specific field */
        struct in6_addr address_un_in6;
    } address;
} Address;
typedef struct {
    uint64_t secs : 44;
    uint64_t usecs : 20;
} SCTime_t;
typedef struct ThresholdEntry_original_ {
    uint32_t key[5];

    SCTime_t tv_timeout;    /**< Timeout for new_action (for rate_filter)
                                 its not "seconds", that define the time interval */
    uint32_t seconds;       /**< Event seconds */
    uint32_t current_count; /**< Var for count control */

    union {
        struct {
            uint32_t next_value;
        } backoff;
        struct {
            SCTime_t tv1;  /**< Var for time control */
            Address addr;  /* used for src/dst/either tracking */
            Address addr2; /* used for both tracking */
        };
    };

} ThresholdEntry_original;
typedef struct ThresholdEntry_patched_ {
    uint32_t key[5];

    SCTime_t tv_timeout;    /**< Timeout for new_action (for rate_filter)
                                 its not "seconds", that define the time interval */
    uint32_t rate_timeout;  /**< Retain active rate_filter state during cleanup. */
    uint32_t seconds;       /**< Event seconds */
    uint32_t current_count; /**< Var for count control */

    union {
        struct {
            uint32_t next_value;
        } backoff;
        struct {
            SCTime_t tv1;  /**< Var for time control */
            Address addr;  /* used for src/dst/either tracking */
            Address addr2; /* used for both tracking */
        };
    };

} ThresholdEntry_patched;
typedef struct ThresholdEntry_compact_ {
    uint32_t key[5];
    uint32_t rate_timeout;  /**< Retain active rate_filter state during cleanup. */

    SCTime_t tv_timeout;    /**< Timeout for new_action (for rate_filter)
                                 its not "seconds", that define the time interval */
    uint32_t seconds;       /**< Event seconds */
    uint32_t current_count; /**< Var for count control */

    union {
        struct {
            uint32_t next_value;
        } backoff;
        struct {
            SCTime_t tv1;  /**< Var for time control */
            Address addr;  /* used for src/dst/either tracking */
            Address addr2; /* used for both tracking */
        };
    };

} ThresholdEntry_compact;

int main(void)
{
    printf("original=%zu candidate=%zu compact=%zu\n", sizeof(ThresholdEntry_original), sizeof(ThresholdEntry_patched), sizeof(ThresholdEntry_compact));
    printf("timeout offsets: original=%zu candidate=%zu compact=%zu\n", offsetof(ThresholdEntry_original, tv_timeout), offsetof(ThresholdEntry_patched, tv_timeout), offsetof(ThresholdEntry_compact, tv_timeout));
    printf("compact cached timeout offset=%zu\n", offsetof(ThresholdEntry_compact, rate_timeout));
    return 0;
}
