#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by AudioBridge FFI functions. */
#define AB_OK 0
#define AB_ERR_NULL (-1)
#define AB_ERR_INVALID_ARG (-2)
#define AB_ERR_CRYPTO (-3)
#define AB_ERR_CONFIG (-4)
#define AB_ERR_IO (-5)
#define AB_ERR_INTERNAL (-6)

/* Opaque handles for live sender and receiver engines. */
typedef struct AbSenderHandle AbSenderHandle;
typedef struct AbReceiverHandle AbReceiverHandle;

/* Live sender telemetry snapshot. */
typedef struct AbSenderStats {
    uint64_t packets_sent;
    uint64_t send_errors;
    uint64_t dropped_frames;
    uint8_t active_sink_slot;
    bool is_running;
} AbSenderStats;

/* Live receiver telemetry snapshot. */
typedef struct AbReceiverStats {
    uint64_t accepted_packets;
    uint64_t rejected_packets;
    uint64_t contention_dropped;
    uint64_t control_responses;
    uint64_t received_frames;
    uint8_t active_sink_slot;
    uint32_t active_senders;
    uint64_t underruns;
    uint64_t overruns;
    int32_t drift_ppm_x100;
    bool is_running;
} AbReceiverStats;

/* Version and memory management. */
const char *ab_version(void);
void ab_free_string(char *ptr);

/* Key management & canonical vector verification. */
int32_t ab_keygen_file(
    const char *path,
    bool force,
    char *err_buf,
    size_t err_len
);

int32_t ab_verify_vectors(
    const char *vectors_path,
    char **out_json,
    char *err_buf,
    size_t err_len
);

/* Pool configuration & peer discovery / authenticated sink queries. */
int32_t ab_pool_load_or_default(
    const char *path,
    char **out_json,
    char *err_buf,
    size_t err_len
);

int32_t ab_pool_save(
    const char *path,
    const char *pool_json,
    char *err_buf,
    size_t err_len
);

int32_t ab_pool_query_sinks(
    const char *pool_path,
    const char *peer_id,
    const char *bind_ip_nullable,
    uint64_t timeout_ms,
    char **out_json,
    char *err_buf,
    size_t err_len
);

int32_t ab_query_sinks_direct(
    const char *target_json,
    uint64_t timeout_ms,
    char **out_json,
    char *err_buf,
    size_t err_len
);

int32_t ab_pool_discover_tailscale(
    char **out_json,
    char *err_buf,
    size_t err_len
);

/* Test tone & bounded packet transmission helpers. */
int32_t ab_send_test_tone(
    const char *target_json,
    uint32_t duration_ms,
    float amplitude,
    uint64_t *out_packets,
    char *err_buf,
    size_t err_len
);

int32_t ab_send_packets_json(
    const char *target_json,
    uint64_t packets,
    uint64_t pace_ms,
    char **out_json,
    char *err_buf,
    size_t err_len
);

/* Zero-copy real-time sender FFI (lock-free SPSC ring). */
AbSenderHandle *ab_sender_start(
    const char *sender_cfg_json,
    char *err_buf,
    size_t err_len
);

size_t ab_sender_push_planar_f32(
    AbSenderHandle *handle,
    const float *left,
    const float *right,
    size_t frames
);

size_t ab_sender_push_interleaved_f32(
    AbSenderHandle *handle,
    const float *samples,
    size_t frames
);

void ab_sender_set_gain(AbSenderHandle *handle, float gain);
void ab_sender_set_muted(AbSenderHandle *handle, bool muted);
void ab_sender_set_sink_slot(AbSenderHandle *handle, uint8_t slot);

int32_t ab_sender_switch_target(
    AbSenderHandle *handle,
    const char *target_json,
    char *err_buf,
    size_t err_len
);

int32_t ab_sender_stats(const AbSenderHandle *handle, AbSenderStats *out);
void ab_sender_stop(AbSenderHandle *handle);

/* Zero-copy real-time receiver FFI (lock-free SPSC ring + adaptive drift resampler). */
AbReceiverHandle *ab_receiver_start(
    const char *recv_cfg_json,
    const char *exposed_sinks_json,
    char *err_buf,
    size_t err_len
);

uint16_t ab_receiver_local_port(const AbReceiverHandle *handle);

size_t ab_receiver_pull_interleaved_f32(
    AbReceiverHandle *handle,
    float *out,
    size_t frames
);

size_t ab_receiver_pull_planar_f32(
    AbReceiverHandle *handle,
    float *left,
    float *right,
    size_t frames
);

int32_t ab_receiver_stats(const AbReceiverHandle *handle, AbReceiverStats *out);
void ab_receiver_stop(AbReceiverHandle *handle);

/* Interop capture helper (fail-closed UDP receiver -> JSON summary). */
int32_t ab_recv_capture_json(
    const char *recv_cfg_json,
    const char *exposed_sinks_json,
    uint64_t expect_packets,
    uint64_t timeout_sec,
    char **out_json,
    char *err_buf,
    size_t err_len
);

#ifdef __cplusplus
}
#endif
