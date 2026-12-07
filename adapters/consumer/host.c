#define _GNU_SOURCE
#include "protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { DEADLINE_MS = 5000 };

static int64_t now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int remaining_ms(int64_t deadline) {
    int64_t now = now_ms();
    return now < 0 || now >= deadline ? 0 : (int)(deadline - now);
}

static int ready(int fd, short events, int64_t deadline) {
    struct pollfd watched = {fd, events, 0};
    for (;;) {
        int rc = poll(&watched, 1, remaining_ms(deadline));
        if (rc > 0) return 0;
        if (rc == 0 || errno != EINTR) return -1;
    }
}

static int send_bytes(int fd, const uint8_t *bytes, size_t len, int64_t deadline) {
    while (len) {
        if (!remaining_ms(deadline)) return -1;
        ssize_t n = send(fd, bytes, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            bytes += n;
            len -= (size_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (ready(fd, POLLOUT, deadline) != 0) return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int send_request(int fd, uint8_t op, const field *fields, size_t count,
                        int64_t deadline) {
    uint8_t head[FRAME_SIZE];
    frame(head, op, 0, count);
    if (send_bytes(fd, head, sizeof head, deadline) != 0) return -1;
    for (size_t i = 0; i < count; ++i) {
        uint8_t len[4];
        le(len, sizeof len, fields[i].len);
        if (send_bytes(fd, len, sizeof len, deadline) != 0 ||
            send_bytes(fd, fields[i].bytes, fields[i].len, deadline) != 0) return -1;
    }
    return shutdown(fd, SHUT_WR);
}

/* The extra byte detects replies with trailing data. EOF is required. */
static ssize_t receive_reply(int fd, uint8_t *reply, size_t capacity, int64_t deadline) {
    size_t used = 0;
    while (used < capacity) {
        if (!remaining_ms(deadline)) return -1;
        ssize_t n = recv(fd, reply + used, capacity - used, MSG_DONTWAIT);
        if (n == 0) return (ssize_t)used;
        if (n > 0) {
            used += (size_t)n;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (ready(fd, POLLIN, deadline) != 0) return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return (ssize_t)used;
}

static int lift_descriptor(int *fd) {
    if (*fd > STDERR_FILENO) return 0;
    int lifted = fcntl(*fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (lifted < 0) return -1;
    close(*fd);
    *fd = lifted;
    return 0;
}

static int spawn_worker(const char *path, int channel, pid_t *pid) {
    posix_spawn_file_actions_t actions;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc != 0) return rc;
    rc = posix_spawn_file_actions_adddup2(&actions, channel, STDIN_FILENO);
    if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, channel, STDOUT_FILENO);
    if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (rc == 0) rc = posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1);
    char *argv[] = {(char *)path, NULL};
    char *env[] = {NULL};
    if (rc == 0) rc = posix_spawn(pid, path, &actions, NULL, argv, env);
    posix_spawn_file_actions_destroy(&actions);
    return rc;
}

static bendbsv_status collect(pid_t child, int64_t deadline) {
    for (;;) {
        int status;
        pid_t rc = waitpid(child, &status, WNOHANG);
        if (rc == child) {
            return WIFEXITED(status) && WEXITSTATUS(status) == 0
                ? BENDBSV_OK : BENDBSV_WORKER_FAILED;
        }
        if (rc < 0 && errno != EINTR) return BENDBSV_WORKER_FAILED;
        if (!remaining_ms(deadline)) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            return BENDBSV_WORKER_DEADLINE;
        }
        const struct timespec interval = {0, 1000000};
        nanosleep(&interval, NULL);
    }
}

static bendbsv_status execute(const char *path, uint8_t op, const field *fields,
                             size_t count, bendbsv_result *result) {
    int64_t start = now_ms();
    if (start < 0) return BENDBSV_WORKER_START_FAILED;
    int64_t deadline = start + DEADLINE_MS;
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) != 0)
        return BENDBSV_WORKER_START_FAILED;
    pid_t child;
    int rc = lift_descriptor(&channel[0]);
    if (rc == 0) rc = lift_descriptor(&channel[1]);
    if (rc == 0) rc = spawn_worker(path, channel[1], &child);
    close(channel[1]);
    if (rc != 0) {
        close(channel[0]);
        return BENDBSV_WORKER_START_FAILED;
    }
    uint8_t reply[FRAME_SIZE + RESULT_SIZE + 1];
    ssize_t len = -1;
    if (send_request(channel[0], op, fields, count, deadline) == 0)
        len = receive_reply(channel[0], reply, sizeof reply, deadline);
    close(channel[0]);
    int timed_out = len < 0 && !remaining_ms(deadline);
    bendbsv_status finished = collect(child, deadline);
    if (timed_out) return BENDBSV_WORKER_DEADLINE;
    if (finished != BENDBSV_OK) return finished;
    if (len < FRAME_SIZE || !frame_valid(reply, op) || !domain_status(op, reply[5]))
        return BENDBSV_WORKER_PROTOCOL;
    size_t payload = reply[5] == BENDBSV_OK ? RESULT_SIZE : 0;
    if ((size_t)len != FRAME_SIZE + payload || read_le(reply + 6, 2) != payload)
        return BENDBSV_WORKER_PROTOCOL;
    if (reply[5] == BENDBSV_OK) {
        memcpy(result->txid, reply + FRAME_SIZE, sizeof result->txid);
        memcpy(result->amount_le, reply + FRAME_SIZE + sizeof result->txid, sizeof result->amount_le);
    }
    return reply[5];
}

static int valid_bytes(const char *worker, const uint8_t *input, size_t len,
                       const bendbsv_result *result) {
    return worker && worker[0] == '/' && (input || len == 0) && result;
}

bendbsv_status bendbsv_inspect_raw_tx(const char *worker, const uint8_t *raw,
                                    size_t raw_len, bendbsv_result *result) {
    if (!valid_bytes(worker, raw, raw_len, result)) return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field input = {raw, raw_len};
    return execute(worker, RAW, &input, 1, result);
}

bendbsv_status bendbsv_verify_receipt(const char *worker, const uint8_t *receipt,
                                     size_t receipt_len,
                                     const bendbsv_receipt_options *o,
                                     bendbsv_result *result) {
    if (!valid_bytes(worker, receipt, receipt_len, result) || !o ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 || o->has_anchor > 1 ||
        o->has_finality > 1 || o->exact_sequences > 1 ||
        (!o->headers && o->header_count) || (!o->sequences && o->sequence_count) ||
        (!o->exact_sequences && o->sequence_count)) return BENDBSV_BAD_ARGUMENT;
    if (receipt_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->sequence_count > BENDBSV_MAX_SEQUENCES || o->script_work > BENDBSV_MAX_SCRIPT_WORK)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[11] = {o->mode, o->has_anchor, o->has_finality, o->exact_sequences, o->script_flags};
    le(meta + 5, 2, o->script_work);
    le(meta + 7, 4, o->locktime);
    uint8_t heights_fees[5][8];
    le(heights_fees[0], 8, o->base_height);
    le(heights_fees[1], 8, o->anchor_height);
    le(heights_fees[2], 8, o->minimum_fee);
    le(heights_fees[3], 8, o->finality_height);
    le(heights_fees[4], 8, o->finality_mtp);
    uint8_t sequences[BENDBSV_MAX_SEQUENCES * 4];
    for (size_t i = 0; i < o->sequence_count; ++i) le(sequences + i * 4, 4, o->sequences[i]);
    field fields[MAX_FIELDS] = {
        {receipt, receipt_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}, {sequences, o->sequence_count * 4}
    };
    for (size_t i = 0; i < o->header_count; ++i) fields[RECEIPT_FIELDS + i] = (field){o->headers[i], 80};
    return execute(worker, RECEIPT, fields, RECEIPT_FIELDS + o->header_count, result);
}
