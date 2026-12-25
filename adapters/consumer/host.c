#define _GNU_SOURCE
#include "protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { DEADLINE_MS = BENDBSV_DEFAULT_DEADLINE_MS, CLOSE_GRACE_MS = 500 };

typedef struct {
    pthread_mutex_t mu;
    char *path;
    int fd;
    pid_t pid;
    uint64_t calls;
    uint64_t spawns;
} worker_slot;

struct bendbsv_session {
    worker_slot core;
    worker_slot wallet;
    uint32_t deadline_ms;
};

typedef struct {
    bendbsv_session *session;
    const char *worker;
} exec_target;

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

static int send_request_frame(int fd, uint8_t op, const field *fields, size_t count,
                              int64_t deadline, int close_write) {
    uint8_t head[FRAME_SIZE];
    frame(head, op, 0, count);
    if (send_bytes(fd, head, sizeof head, deadline) != 0) return -1;
    for (size_t i = 0; i < count; ++i) {
        uint8_t len[4];
        le(len, sizeof len, fields[i].len);
        if (send_bytes(fd, len, sizeof len, deadline) != 0 ||
            send_bytes(fd, fields[i].bytes, fields[i].len, deadline) != 0) return -1;
    }
    return close_write ? shutdown(fd, SHUT_WR) : 0;
}

/* The extra byte detects replies with trailing data. EOF is required (one-shot). */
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

/* Exact framed read for persistent session mode. Returns 0 ok, -2 timeout, -1 error/EOF. */
static int recv_exact(int fd, uint8_t *out, size_t len, int64_t deadline) {
    size_t used = 0;
    while (used < len) {
        if (!remaining_ms(deadline)) return -2;
        ssize_t n = recv(fd, out + used, len - used, MSG_DONTWAIT);
        if (n > 0) {
            used += (size_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (ready(fd, POLLIN, deadline) != 0) return !remaining_ms(deadline) ? -2 : -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int lift_descriptor(int *fd) {
    if (*fd > STDERR_FILENO) return 0;
    int lifted = fcntl(*fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (lifted < 0) return -1;
    close(*fd);
    *fd = lifted;
    return 0;
}

static int spawn_worker(const char *path, int channel, pid_t *pid, int session_mode) {
    posix_spawn_file_actions_t actions;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc != 0) return rc;
    rc = posix_spawn_file_actions_adddup2(&actions, channel, STDIN_FILENO);
    if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, channel, STDOUT_FILENO);
    if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (rc == 0) rc = posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1);
    char arg_session[] = "--session";
    char *argv_oneshot[] = {(char *)path, NULL};
    char *argv_session[] = {(char *)path, arg_session, NULL};
    char *env[] = {NULL};
    if (rc == 0)
        rc = posix_spawn(pid, path, &actions, NULL,
                         session_mode ? argv_session : argv_oneshot, env);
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

static int valid_worker(const char *worker) {
    return worker && worker[0] == '/';
}

static int valid_buf(const uint8_t *p, size_t len) {
    return p != NULL || len == 0;
}

static int valid_target(exec_target t) {
    return t.session != NULL || valid_worker(t.worker);
}

static bendbsv_status decode_reply_payload(uint8_t op, const uint8_t *reply, size_t len,
                                           size_t fixed_payload, uint8_t *payload_out,
                                           size_t payload_cap, size_t *payload_len) {
    if (len < FRAME_SIZE || !frame_valid(reply, op) || !domain_status(op, reply[5]))
        return BENDBSV_WORKER_PROTOCOL;
    size_t declared = read_le(reply + 6, 2);
    if (reply[5] != BENDBSV_OK) {
        if (len != FRAME_SIZE || declared != 0)
            return BENDBSV_WORKER_PROTOCOL;
        return reply[5];
    }
    if (len != FRAME_SIZE + declared || declared > BENDBSV_MAX_REPLY_BYTES)
        return BENDBSV_WORKER_PROTOCOL;
    if (fixed_payload != (size_t)-1 && declared != fixed_payload)
        return BENDBSV_WORKER_PROTOCOL;
    if (payload_len) *payload_len = declared;
    if (declared > payload_cap) return BENDBSV_BUFFER_TOO_SMALL;
    if (declared > 0 && payload_out)
        memcpy(payload_out, reply + FRAME_SIZE, declared);
    return BENDBSV_OK;
}

/* --- One-shot worker execution --- */

static bendbsv_status execute_raw_oneshot(const char *path, uint8_t op, const field *fields,
                                          size_t count, size_t fixed_payload,
                                          uint8_t *payload_out, size_t payload_cap,
                                          size_t *payload_len) {
    int64_t start = now_ms();
    if (start < 0) return BENDBSV_WORKER_START_FAILED;
    int64_t deadline = start + DEADLINE_MS;
    const size_t reply_cap = FRAME_SIZE + BENDBSV_MAX_REPLY_BYTES + 1;
    uint8_t *reply = (uint8_t *)malloc(reply_cap);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) != 0) {
        free(reply);
        return BENDBSV_WORKER_START_FAILED;
    }
    pid_t child;
    int rc = lift_descriptor(&channel[0]);
    if (rc == 0) rc = lift_descriptor(&channel[1]);
    if (rc == 0) rc = spawn_worker(path, channel[1], &child, 0);
    close(channel[1]);
    if (rc != 0) {
        close(channel[0]);
        free(reply);
        return BENDBSV_WORKER_START_FAILED;
    }
    ssize_t len = -1;
    if (send_request_frame(channel[0], op, fields, count, deadline, 1) == 0)
        len = receive_reply(channel[0], reply, reply_cap, deadline);
    close(channel[0]);
    int timed_out = len < 0 && !remaining_ms(deadline);
    bendbsv_status finished = collect(child, deadline);
    bendbsv_status out_st;
    if (timed_out) out_st = BENDBSV_WORKER_DEADLINE;
    else if (finished != BENDBSV_OK) out_st = finished;
    else if (len < 0) out_st = BENDBSV_WORKER_PROTOCOL;
    else out_st = decode_reply_payload(op, reply, (size_t)len, fixed_payload,
                                       payload_out, payload_cap, payload_len);
    free(reply);
    return out_st;
}

/* --- Persistent session worker lifecycle & execution --- */

static void slot_teardown_locked(worker_slot *slot, int graceful) {
    if (slot->fd >= 0) {
        close(slot->fd);
        slot->fd = -1;
    }
    if (slot->pid > 0) {
        pid_t child = slot->pid;
        slot->pid = -1;
        if (graceful) {
            int64_t start = now_ms();
            int64_t deadline = start >= 0 ? start + CLOSE_GRACE_MS : 0;
            (void)collect(child, deadline);
        } else {
            int status;
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        }
    }
}

static bendbsv_status slot_spawn_locked(worker_slot *slot) {
    if (!slot->path) return BENDBSV_BAD_ARGUMENT;
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) != 0)
        return BENDBSV_WORKER_START_FAILED;
    pid_t child;
    int rc = lift_descriptor(&channel[0]);
    if (rc == 0) rc = lift_descriptor(&channel[1]);
    if (rc == 0) rc = spawn_worker(slot->path, channel[1], &child, 1);
    close(channel[1]);
    if (rc != 0) {
        close(channel[0]);
        return BENDBSV_WORKER_START_FAILED;
    }
    slot->fd = channel[0];
    slot->pid = child;
    slot->spawns += 1;
    return BENDBSV_OK;
}

static int slot_peer_dead_locked(worker_slot *slot) {
    if (slot->fd < 0 || slot->pid <= 0) return 1;
    struct pollfd p = {slot->fd, POLLIN | POLLHUP | POLLERR, 0};
    int rc = poll(&p, 1, 0);
    if (rc < 0) return 1;
    if (rc > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) return 1;
    int status;
    pid_t w = waitpid(slot->pid, &status, WNOHANG);
    if (w == slot->pid) {
        slot->pid = -1;
        close(slot->fd);
        slot->fd = -1;
        return 1;
    }
    return 0;
}

static bendbsv_status execute_raw_session(bendbsv_session *s, uint8_t op,
                                          const field *fields, size_t count,
                                          size_t fixed_payload,
                                          uint8_t *payload_out, size_t payload_cap,
                                          size_t *payload_len) {
    worker_slot *slot = valid_wallet_op(op) ? &s->wallet : &s->core;
    if (!slot->path) return BENDBSV_BAD_ARGUMENT;

    int64_t start = now_ms();
    if (start < 0) return BENDBSV_WORKER_START_FAILED;
    int64_t deadline = start + (int64_t)s->deadline_ms;
    uint8_t *reply = (uint8_t *)malloc(FRAME_SIZE + BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;

    pthread_mutex_lock(&slot->mu);

    /* If a live worker died while idle between previous completed calls, respawn cleanly. */
    if (slot->fd >= 0 && slot->calls > 0 && slot_peer_dead_locked(slot)) {
        slot_teardown_locked(slot, 0);
    }
    if (slot->fd < 0) {
        bendbsv_status sp = slot_spawn_locked(slot);
        if (sp != BENDBSV_OK) {
            pthread_mutex_unlock(&slot->mu);
            free(reply);
            return sp;
        }
    }

    bendbsv_status st = BENDBSV_OK;
    if (send_request_frame(slot->fd, op, fields, count, deadline, 0) != 0) {
        st = !remaining_ms(deadline) ? BENDBSV_WORKER_DEADLINE : BENDBSV_WORKER_FAILED;
        slot_teardown_locked(slot, 0);
        pthread_mutex_unlock(&slot->mu);
        free(reply);
        return st;
    }

    int hrc = recv_exact(slot->fd, reply, FRAME_SIZE, deadline);
    if (hrc != 0) {
        st = (hrc == -2) ? BENDBSV_WORKER_DEADLINE : BENDBSV_WORKER_FAILED;
        slot_teardown_locked(slot, 0);
        pthread_mutex_unlock(&slot->mu);
        free(reply);
        return st;
    }

    if (!frame_valid(reply, op) || !domain_status(op, reply[5])) {
        slot_teardown_locked(slot, 0);
        pthread_mutex_unlock(&slot->mu);
        free(reply);
        return BENDBSV_WORKER_PROTOCOL;
    }

    size_t declared = read_le(reply + 6, 2);
    if ((reply[5] != BENDBSV_OK && declared != 0) || declared > BENDBSV_MAX_REPLY_BYTES ||
        (reply[5] == BENDBSV_OK && fixed_payload != (size_t)-1 && declared != fixed_payload)) {
        slot_teardown_locked(slot, 0);
        pthread_mutex_unlock(&slot->mu);
        free(reply);
        return BENDBSV_WORKER_PROTOCOL;
    }

    if (declared > 0) {
        int brc = recv_exact(slot->fd, reply + FRAME_SIZE, declared, deadline);
        if (brc != 0) {
            st = (brc == -2) ? BENDBSV_WORKER_DEADLINE : BENDBSV_WORKER_FAILED;
            slot_teardown_locked(slot, 0);
            pthread_mutex_unlock(&slot->mu);
            free(reply);
            return st;
        }
    }

    slot->calls += 1;
    pthread_mutex_unlock(&slot->mu);
    st = decode_reply_payload(op, reply, FRAME_SIZE + declared, fixed_payload,
                              payload_out, payload_cap, payload_len);
    free(reply);
    return st;
}

static bendbsv_status execute_raw(exec_target t, uint8_t op, const field *fields,
                                  size_t count, size_t fixed_payload,
                                  uint8_t *payload_out, size_t payload_cap,
                                  size_t *payload_len) {
    if (t.session)
        return execute_raw_session(t.session, op, fields, count, fixed_payload,
                                   payload_out, payload_cap, payload_len);
    return execute_raw_oneshot(t.worker, op, fields, count, fixed_payload,
                               payload_out, payload_cap, payload_len);
}

static bendbsv_status execute_result(exec_target t, uint8_t op, const field *fields,
                                     size_t count, bendbsv_result *result) {
    uint8_t out[RESULT_SIZE];
    size_t got = 0;
    bendbsv_status st = execute_raw(t, op, fields, count, RESULT_SIZE, out, sizeof out, &got);
    if (st == BENDBSV_OK) {
        memcpy(result->txid, out, sizeof result->txid);
        memcpy(result->amount_le, out + sizeof result->txid, sizeof result->amount_le);
    }
    return st;
}

static bendbsv_status execute_cstr(exec_target t, uint8_t op, const field *fields,
                                   size_t count, char *out, size_t out_cap, size_t *out_len) {
    uint8_t *tmp = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!tmp) return BENDBSV_WORKER_START_FAILED;
    size_t got = 0;
    bendbsv_status st = execute_raw(t, op, fields, count, (size_t)-1, tmp, BENDBSV_MAX_REPLY_BYTES, &got);
    if (st != BENDBSV_OK) {
        free(tmp);
        return st;
    }
    if (out_len) *out_len = got;
    if (got + 1 > out_cap) {
        free(tmp);
        return BENDBSV_BUFFER_TOO_SMALL;
    }
    if (got > 0) memcpy(out, tmp, got);
    out[got] = '\0';
    free(tmp);
    return BENDBSV_OK;
}

static char *dup_path(const char *s) {
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy) memcpy(copy, s, n);
    return copy;
}

/* --- Session lifecycle public API --- */

bendbsv_status bendbsv_session_open(const char *worker_path,
                                    const char *wallet_worker_path,
                                    uint32_t deadline_ms,
                                    bendbsv_session **out) {
    if (!out || (!worker_path && !wallet_worker_path) ||
        (worker_path && !valid_worker(worker_path)) ||
        (wallet_worker_path && !valid_worker(wallet_worker_path)) ||
        deadline_ms > BENDBSV_MAX_DEADLINE_MS)
        return BENDBSV_BAD_ARGUMENT;
    *out = NULL;

    bendbsv_session *s = (bendbsv_session *)calloc(1, sizeof *s);
    if (!s) return BENDBSV_WORKER_START_FAILED;
    s->core.fd = -1;
    s->core.pid = -1;
    s->wallet.fd = -1;
    s->wallet.pid = -1;
    s->deadline_ms = deadline_ms ? deadline_ms : DEADLINE_MS;
    if (pthread_mutex_init(&s->core.mu, NULL) != 0) {
        free(s);
        return BENDBSV_WORKER_START_FAILED;
    }
    if (pthread_mutex_init(&s->wallet.mu, NULL) != 0) {
        pthread_mutex_destroy(&s->core.mu);
        free(s);
        return BENDBSV_WORKER_START_FAILED;
    }

    if (worker_path) {
        s->core.path = dup_path(worker_path);
        if (!s->core.path) {
            bendbsv_session_close(s);
            return BENDBSV_WORKER_START_FAILED;
        }
    }
    if (wallet_worker_path) {
        s->wallet.path = dup_path(wallet_worker_path);
        if (!s->wallet.path) {
            bendbsv_session_close(s);
            return BENDBSV_WORKER_START_FAILED;
        }
    }

    if (s->core.path) {
        bendbsv_status st = slot_spawn_locked(&s->core);
        if (st != BENDBSV_OK) {
            bendbsv_session_close(s);
            return st;
        }
    }
    if (s->wallet.path) {
        bendbsv_status st = slot_spawn_locked(&s->wallet);
        if (st != BENDBSV_OK) {
            bendbsv_session_close(s);
            return st;
        }
    }

    *out = s;
    return BENDBSV_OK;
}

void bendbsv_session_close(bendbsv_session *session) {
    if (!session) return;
    pthread_mutex_lock(&session->core.mu);
    slot_teardown_locked(&session->core, 1);
    free(session->core.path);
    session->core.path = NULL;
    pthread_mutex_unlock(&session->core.mu);

    pthread_mutex_lock(&session->wallet.mu);
    slot_teardown_locked(&session->wallet, 1);
    free(session->wallet.path);
    session->wallet.path = NULL;
    pthread_mutex_unlock(&session->wallet.mu);

    pthread_mutex_destroy(&session->core.mu);
    pthread_mutex_destroy(&session->wallet.mu);
    free(session);
}

bendbsv_status bendbsv_session_reset(bendbsv_session *session) {
    if (!session) return BENDBSV_BAD_ARGUMENT;
    bendbsv_status st = BENDBSV_OK;

    pthread_mutex_lock(&session->core.mu);
    slot_teardown_locked(&session->core, 1);
    if (session->core.path) st = slot_spawn_locked(&session->core);
    pthread_mutex_unlock(&session->core.mu);
    if (st != BENDBSV_OK) return st;

    pthread_mutex_lock(&session->wallet.mu);
    slot_teardown_locked(&session->wallet, 1);
    if (session->wallet.path) st = slot_spawn_locked(&session->wallet);
    pthread_mutex_unlock(&session->wallet.mu);
    return st;
}

bendbsv_status bendbsv_session_stats(const bendbsv_session *session,
                                     bendbsv_session_stats_info *out) {
    if (!session || !out) return BENDBSV_BAD_ARGUMENT;
    bendbsv_session *s = (bendbsv_session *)session;
    pthread_mutex_lock(&s->core.mu);
    pthread_mutex_lock(&s->wallet.mu);
    out->core_calls = s->core.calls;
    out->wallet_calls = s->wallet.calls;
    out->core_spawns = s->core.spawns;
    out->wallet_spawns = s->wallet.spawns;
    out->deadline_ms = s->deadline_ms;
    out->core_alive = (uint8_t)(s->core.fd >= 0 && s->core.pid > 0);
    out->wallet_alive = (uint8_t)(s->wallet.fd >= 0 && s->wallet.pid > 0);
    pthread_mutex_unlock(&s->wallet.mu);
    pthread_mutex_unlock(&s->core.mu);
    return BENDBSV_OK;
}

/* --- Shared Wave 1 & Wave 2 implementations --- */

static bendbsv_status impl_inspect_raw_tx(exec_target t, const uint8_t *raw,
                                          size_t raw_len, bendbsv_result *result) {
    if (!valid_target(t) || !valid_buf(raw, raw_len) || !result) return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field input = {raw, raw_len};
    return execute_result(t, RAW, &input, 1, result);
}

static bendbsv_status impl_verify_receipt(exec_target t, const uint8_t *receipt,
                                          size_t receipt_len,
                                          const bendbsv_receipt_options *o,
                                          bendbsv_result *result) {
    if (!valid_target(t) || !valid_buf(receipt, receipt_len) || !result || !o ||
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
    field fields[RECEIPT_FIELDS + BENDBSV_MAX_HEADERS] = {
        {receipt, receipt_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}, {sequences, o->sequence_count * 4}
    };
    for (size_t i = 0; i < o->header_count; ++i) fields[RECEIPT_FIELDS + i] = (field){o->headers[i], 80};
    return execute_result(t, RECEIPT, fields, RECEIPT_FIELDS + o->header_count, result);
}

static bendbsv_status impl_verify_payment(exec_target t, const uint8_t *receipt,
                                          size_t receipt_len,
                                          const bendbsv_receipt_options *o,
                                          const bendbsv_recipient *expected_outputs,
                                          size_t expected_count,
                                          bendbsv_result *result) {
    if (!valid_target(t) || !valid_buf(receipt, receipt_len) || !result || !o ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 || o->has_anchor > 1 ||
        o->has_finality > 1 || o->exact_sequences > 1 ||
        (!o->headers && o->header_count) || (!o->sequences && o->sequence_count) ||
        (!o->exact_sequences && o->sequence_count) ||
        (!expected_outputs && expected_count)) return BENDBSV_BAD_ARGUMENT;
    if (receipt_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->sequence_count > BENDBSV_MAX_SEQUENCES || o->script_work > BENDBSV_MAX_SCRIPT_WORK ||
        expected_count > BENDBSV_MAX_BUILD_RECIPIENTS)
        return BENDBSV_RESOURCE_LIMIT;
    for (size_t i = 0; i < expected_count; ++i) {
        if (!valid_buf(expected_outputs[i].locking_script, expected_outputs[i].locking_script_len))
            return BENDBSV_BAD_ARGUMENT;
        if (expected_outputs[i].locking_script_len > BENDBSV_MAX_DATA_BYTES)
            return BENDBSV_RESOURCE_LIMIT;
    }

    uint8_t meta[13] = {o->mode, o->has_anchor, o->has_finality, o->exact_sequences, o->script_flags};
    le(meta + 5, 2, o->script_work);
    le(meta + 7, 4, o->locktime);
    le(meta + 11, 2, expected_count);
    uint8_t heights_fees[5][8];
    le(heights_fees[0], 8, o->base_height);
    le(heights_fees[1], 8, o->anchor_height);
    le(heights_fees[2], 8, o->minimum_fee);
    le(heights_fees[3], 8, o->finality_height);
    le(heights_fees[4], 8, o->finality_mtp);
    uint8_t sequences[BENDBSV_MAX_SEQUENCES * 4];
    for (size_t i = 0; i < o->sequence_count; ++i) le(sequences + i * 4, 4, o->sequences[i]);
    uint8_t exp_sats[BENDBSV_MAX_BUILD_RECIPIENTS][8];
    field fields[RECEIPT_FIELDS + BENDBSV_MAX_BUILD_RECIPIENTS * 2 + BENDBSV_MAX_HEADERS] = {
        {receipt, receipt_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}, {sequences, o->sequence_count * 4}
    };
    size_t count = RECEIPT_FIELDS;
    for (size_t i = 0; i < expected_count; ++i) {
        le(exp_sats[i], 8, expected_outputs[i].satoshis);
        fields[count++] = (field){exp_sats[i], 8};
        fields[count++] = (field){expected_outputs[i].locking_script, expected_outputs[i].locking_script_len};
    }
    for (size_t i = 0; i < o->header_count; ++i) fields[count++] = (field){o->headers[i], 80};
    return execute_result(t, OP_VERIFY_PAYMENT, fields, count, result);
}

static bendbsv_status impl_brc36_encode(exec_target t, uint8_t format,
                                        const bendbsv_brc36_record *rec,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len) {
    if (!valid_target(t) || format > BENDBSV_BRC36_JSON || !rec ||
        rec->has_locking_script > 1 ||
        (!rec->has_locking_script && rec->locking_script_len != 0) ||
        !valid_buf(rec->locking_script, rec->locking_script_len) ||
        !valid_buf(rec->tx, rec->tx_len) ||
        !valid_buf(out, out_cap) || !out_len)
        return BENDBSV_BAD_ARGUMENT;
    if (rec->locking_script_len > BENDBSV_MAX_DATA_BYTES ||
        rec->tx_len > BENDBSV_MAX_RECEIPT_BYTES)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t sub = (format == BENDBSV_BRC36_BINARY) ? 0u : 2u;
    uint8_t vout_le[4], sats_le[8], has_sc = rec->has_locking_script;
    le(vout_le, 4, rec->vout);
    le(sats_le, 8, rec->satoshis);
    field fields[7] = {
        {&sub, 1}, {rec->txid, 32}, {vout_le, 4}, {sats_le, 8},
        {&has_sc, 1}, {rec->locking_script, rec->locking_script_len},
        {rec->tx, rec->tx_len}
    };
    return execute_raw(t, OP_BRC36_CODEC, fields, 7, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_brc36_decode(exec_target t, uint8_t format,
                                        const uint8_t *payload, size_t payload_len,
                                        bendbsv_brc36_decoded *meta_out,
                                        uint8_t *script_out, size_t script_cap,
                                        uint8_t *tx_out, size_t tx_cap) {
    if (!valid_target(t) || format > BENDBSV_BRC36_JSON ||
        !valid_buf(payload, payload_len) || !meta_out ||
        !valid_buf(script_out, script_cap) || !valid_buf(tx_out, tx_cap))
        return BENDBSV_BAD_ARGUMENT;
    if (payload_len > BENDBSV_MAX_RECEIPT_BYTES)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t *reply = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    uint8_t sub = (format == BENDBSV_BRC36_BINARY) ? 1u : 3u;
    field fields[2] = {{&sub, 1}, {payload, payload_len}};
    size_t n = 0;
    bendbsv_status st = execute_raw(t, OP_BRC36_CODEC, fields, 2, (size_t)-1,
                                    reply, BENDBSV_MAX_REPLY_BYTES, &n);
    if (st == BENDBSV_OK) {
        if (n < 53) {
            st = BENDBSV_WORKER_PROTOCOL;
        } else {
            uint8_t has_sc = reply[44];
            size_t sc_len = read_le(reply + 45, 4);
            if (has_sc > 1 || (!has_sc && sc_len != 0) || sc_len > n - 53) {
                st = BENDBSV_WORKER_PROTOCOL;
            } else {
                size_t tx_len = read_le(reply + 49 + sc_len, 4);
                if (tx_len != n - 53 - sc_len) {
                    st = BENDBSV_WORKER_PROTOCOL;
                } else if (sc_len > script_cap || tx_len > tx_cap) {
                    meta_out->locking_script_len = sc_len;
                    meta_out->tx_len = tx_len;
                    st = BENDBSV_BUFFER_TOO_SMALL;
                } else {
                    memcpy(meta_out->txid, reply, 32);
                    meta_out->vout = read_le(reply + 32, 4);
                    meta_out->satoshis = read_le64(reply + 36);
                    meta_out->has_locking_script = has_sc;
                    meta_out->locking_script_len = sc_len;
                    meta_out->tx_len = tx_len;
                    if (sc_len > 0) memcpy(script_out, reply + 49, sc_len);
                    if (tx_len > 0) memcpy(tx_out, reply + 53 + sc_len, tx_len);
                }
            }
        }
    }
    free(reply);
    return st;
}

static bendbsv_status impl_brc36_verify(exec_target t, uint8_t format,
                                        const uint8_t *payload, size_t payload_len,
                                        const bendbsv_spv_options *o,
                                        bendbsv_verified_outpoint *outpoint_out,
                                        uint8_t *script_out, size_t script_cap) {
    if (!valid_target(t) || format > BENDBSV_BRC36_JSON ||
        !valid_buf(payload, payload_len) || !o || !outpoint_out ||
        !valid_buf(script_out, script_cap) ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 ||
        o->has_anchor > 1 || o->has_finality > 1 ||
        (!o->headers && o->header_count))
        return BENDBSV_BAD_ARGUMENT;
    if (payload_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->script_work > BENDBSV_MAX_SCRIPT_WORK)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t *reply = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    uint8_t meta[6] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    uint8_t heights_fees[5][8];
    le(heights_fees[0], 8, o->base_height);
    le(heights_fees[1], 8, o->anchor_height);
    le(heights_fees[2], 8, o->minimum_fee);
    le(heights_fees[3], 8, o->finality_height);
    le(heights_fees[4], 8, o->finality_mtp);
    field fields[1 + SPV_FIELDS + BENDBSV_MAX_HEADERS] = {
        {&format, 1}, {payload, payload_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}
    };
    for (size_t i = 0; i < o->header_count; ++i)
        fields[1 + SPV_FIELDS + i] = (field){o->headers[i], 80};
    size_t n = 0;
    bendbsv_status st = execute_raw(t, OP_BRC36_VERIFY, fields, 1 + SPV_FIELDS + o->header_count,
                                    (size_t)-1, reply, BENDBSV_MAX_REPLY_BYTES, &n);
    if (st == BENDBSV_OK) {
        if (n < 44) {
            st = BENDBSV_WORKER_PROTOCOL;
        } else {
            size_t sc_len = n - 44;
            if (sc_len > script_cap) {
                outpoint_out->locking_script_len = sc_len;
                st = BENDBSV_BUFFER_TOO_SMALL;
            } else {
                memcpy(outpoint_out->txid, reply, 32);
                outpoint_out->vout = read_le(reply + 32, 4);
                outpoint_out->satoshis = read_le64(reply + 36);
                outpoint_out->locking_script_len = sc_len;
                if (sc_len > 0) memcpy(script_out, reply + 44, sc_len);
            }
        }
    }
    free(reply);
    return st;
}

static bendbsv_status impl_verify_spv(exec_target t, const uint8_t *pkg,
                                      size_t pkg_len,
                                      const bendbsv_spv_options *o,
                                      bendbsv_result *result) {
    if (!valid_target(t) || !valid_buf(pkg, pkg_len) || !result || !o ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 || o->has_anchor > 1 ||
        o->has_finality > 1 || (!o->headers && o->header_count))
        return BENDBSV_BAD_ARGUMENT;
    if (pkg_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->script_work > BENDBSV_MAX_SCRIPT_WORK)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[6] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    uint8_t heights_fees[5][8];
    le(heights_fees[0], 8, o->base_height);
    le(heights_fees[1], 8, o->anchor_height);
    le(heights_fees[2], 8, o->minimum_fee);
    le(heights_fees[3], 8, o->finality_height);
    le(heights_fees[4], 8, o->finality_mtp);
    field fields[SPV_FIELDS + BENDBSV_MAX_HEADERS] = {
        {pkg, pkg_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}
    };
    for (size_t i = 0; i < o->header_count; ++i) fields[SPV_FIELDS + i] = (field){o->headers[i], 80};
    return execute_result(t, OP_SPV, fields, SPV_FIELDS + o->header_count, result);
}

static bendbsv_status impl_verify_spv_with_known(exec_target t, const uint8_t *pkg,
                                                 size_t pkg_len,
                                                 const bendbsv_spv_options *o,
                                                 const bendbsv_known_parent *known_parents,
                                                 size_t known_count,
                                                 bendbsv_known_spv_result *result) {
    if (!valid_target(t) || !valid_buf(pkg, pkg_len) || !result || !o ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 || o->has_anchor > 1 ||
        o->has_finality > 1 || (!o->headers && o->header_count) ||
        (!known_parents && known_count))
        return BENDBSV_BAD_ARGUMENT;
    if (pkg_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->script_work > BENDBSV_MAX_SCRIPT_WORK || known_count > BENDBSV_MAX_BUILD_SOURCES)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[8] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    le(meta + 6, 2, known_count);
    uint8_t heights_fees[5][8];
    le(heights_fees[0], 8, o->base_height);
    le(heights_fees[1], 8, o->anchor_height);
    le(heights_fees[2], 8, o->minimum_fee);
    le(heights_fees[3], 8, o->finality_height);
    le(heights_fees[4], 8, o->finality_mtp);

    size_t total_known_bytes = 0;
    for (size_t i = 0; i < known_count; ++i) {
        if (known_parents[i].kind > BENDBSV_KNOWN_SOURCE_OUTPUTS ||
            !valid_buf(known_parents[i].bytes, known_parents[i].len))
            return BENDBSV_BAD_ARGUMENT;
        if (known_parents[i].len > BENDBSV_MAX_RAW_BYTES)
            return BENDBSV_RESOURCE_LIMIT;
        total_known_bytes += 1 + known_parents[i].len;
    }

    uint8_t *known_buf = NULL;
    if (total_known_bytes > 0) {
        known_buf = (uint8_t *)malloc(total_known_bytes);
        if (!known_buf) return BENDBSV_WORKER_START_FAILED;
    }

    field fields[SPV_FIELDS + BENDBSV_MAX_BUILD_SOURCES + BENDBSV_MAX_HEADERS] = {
        {pkg, pkg_len}, {meta, sizeof meta}, {heights_fees[0], 8},
        {heights_fees[1], 8}, {o->anchor_id, 32}, {heights_fees[2], 8},
        {heights_fees[3], 8}, {heights_fees[4], 8}
    };
    size_t off = 0;
    for (size_t i = 0; i < known_count; ++i) {
        known_buf[off] = known_parents[i].kind;
        if (known_parents[i].len > 0)
            memcpy(known_buf + off + 1, known_parents[i].bytes, known_parents[i].len);
        fields[SPV_FIELDS + i] = (field){known_buf + off, 1 + known_parents[i].len};
        off += 1 + known_parents[i].len;
    }
    for (size_t i = 0; i < o->header_count; ++i)
        fields[SPV_FIELDS + known_count + i] = (field){o->headers[i], 80};

    uint8_t reply[41];
    size_t got = 0;
    bendbsv_status st = execute_raw(t, OP_SPV_KNOWN, fields,
                                    SPV_FIELDS + known_count + o->header_count,
                                    41, reply, sizeof reply, &got);
    free(known_buf);
    if (st == BENDBSV_OK) {
        if (got != 41 || reply[0] > BENDBSV_SPV_KNOWN_ASSUMED) return BENDBSV_WORKER_PROTOCOL;
        result->trust_tier = reply[0];
        memcpy(result->txid, reply + 1, 32);
        memcpy(result->amount_le, reply + 33, 8);
    }
    return st;
}

static bendbsv_status impl_verify_spv_at_heights(exec_target t, const uint8_t *pkg,
    size_t len, const bendbsv_sparse_spv_options *o, bendbsv_result *result) {
    if (!valid_target(t) || !valid_buf(pkg, len) || !o || !result ||
        o->mode > BENDBSV_ATOMIC_BEEF || o->script_flags > 63 || o->has_finality > 1 ||
        (!o->headers && o->header_count)) return BENDBSV_BAD_ARGUMENT;
    if (len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS ||
        o->script_work > BENDBSV_MAX_SCRIPT_WORK) return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[5] = {o->mode, o->has_finality, o->script_flags};
    le(meta + 3, 2, o->script_work);
    uint8_t policy[3][8];
    le(policy[0], 8, o->minimum_fee);
    le(policy[1], 8, o->finality_height);
    le(policy[2], 8, o->finality_mtp);
    field fields[SPARSE_SPV_FIELDS + SPARSE_HEADER_FIELDS * BENDBSV_MAX_HEADERS] = {
        {pkg, len}, {meta, sizeof meta}, {policy[0], 8}, {policy[1], 8}, {policy[2], 8}
    };
    uint8_t heights[BENDBSV_MAX_HEADERS][8];
    size_t count = SPARSE_SPV_FIELDS;
    for (size_t i = 0; i < o->header_count; ++i) {
        le(heights[i], 8, o->headers[i].height);
        fields[count++] = (field){heights[i], 8};
        fields[count++] = (field){o->headers[i].id, 32};
        fields[count++] = (field){o->headers[i].header, 80};
    }
    return execute_result(t, OP_SPV_AT_HEIGHTS, fields, count, result);
}

static bendbsv_status impl_tsc_verify(exec_target t, const uint8_t *proof, size_t proof_len,
                                      const bendbsv_tsc_verify_options *o,
                                      bendbsv_tsc_verified *out) {
    if (!valid_target(t) || !valid_buf(proof, proof_len) || !o || !out ||
        o->allow_legacy_targets > 1 || o->check_pow > 1 ||
        o->has_claimed_height > 1 || o->has_expected_txid > 1 ||
        (!o->headers && o->header_count))
        return BENDBSV_BAD_ARGUMENT;
    if (proof_len > BENDBSV_MAX_RECEIPT_BYTES || o->header_count > BENDBSV_MAX_HEADERS)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t flags = (uint8_t)((o->allow_legacy_targets ? 1u : 0u)
        | (o->check_pow ? 2u : 0u)
        | (o->has_claimed_height ? 4u : 0u)
        | (o->has_expected_txid ? 8u : 0u));
    uint8_t claimed_le[8];
    le(claimed_le, 8, o->claimed_height);
    field fields[TSC_VERIFY_FIELDS + SPARSE_HEADER_FIELDS * BENDBSV_MAX_HEADERS] = {
        {proof, proof_len},
        {&flags, 1},
        {o->has_claimed_height ? claimed_le : NULL, o->has_claimed_height ? 8u : 0u},
        {o->has_expected_txid ? o->expected_txid : NULL, o->has_expected_txid ? 32u : 0u}
    };
    uint8_t heights[BENDBSV_MAX_HEADERS][8];
    size_t count = TSC_VERIFY_FIELDS;
    for (size_t i = 0; i < o->header_count; ++i) {
        le(heights[i], 8, o->headers[i].height);
        fields[count++] = (field){heights[i], 8};
        fields[count++] = (field){o->headers[i].id, 32};
        fields[count++] = (field){o->headers[i].header, 80};
    }
    uint8_t reply[104];
    size_t n = 0;
    bendbsv_status st = execute_raw(t, OP_TSC_VERIFY, fields, count, 104, reply, sizeof reply, &n);
    if (st == BENDBSV_OK) {
        if (n != 104) return BENDBSV_WORKER_PROTOCOL;
        out->height = read_le64(reply);
        memcpy(out->block_hash, reply + 8, 32);
        memcpy(out->txid, reply + 40, 32);
        memcpy(out->merkle_root, reply + 72, 32);
    }
    return st;
}

static bendbsv_status impl_beef_bytes(exec_target t, uint8_t op, const field *fields,
    size_t count, uint8_t *out, size_t capacity, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(out, capacity) || !out_len) return BENDBSV_BAD_ARGUMENT;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(fields[i].bytes, fields[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (fields[i].len > BENDBSV_MAX_RECEIPT_BYTES) return BENDBSV_RESOURCE_LIMIT;
    }
    return execute_raw(t, op, fields, count, (size_t)-1, out, capacity, out_len);
}

static bendbsv_status impl_beef_required_heights(exec_target t, const uint8_t *pkg, size_t len,
    uint64_t *heights, size_t capacity, size_t *height_count) {
    if ((!heights && capacity) || !height_count) return BENDBSV_BAD_ARGUMENT;
    uint8_t *reply = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    field input = {pkg, len};
    size_t count = 0;
    bendbsv_status status = impl_beef_bytes(t, OP_BEEF_HEIGHTS, &input, 1,
        reply, BENDBSV_MAX_REPLY_BYTES, &count);
    if (status == BENDBSV_OK) {
        if (count % 8) status = BENDBSV_WORKER_PROTOCOL;
        else {
            *height_count = count / 8;
            if (*height_count > capacity) status = BENDBSV_BUFFER_TOO_SMALL;
            else for (size_t i = 0; i < *height_count; ++i) heights[i] = read_le64(reply + 8 * i);
        }
    }
    free(reply);
    return status;
}

static bendbsv_status impl_beef_merge(exec_target t, const uint8_t *left, size_t left_len,
    const uint8_t *right, size_t right_len, uint8_t *out, size_t capacity, size_t *out_len) {
    field fields[] = {{left, left_len}, {right, right_len}};
    return impl_beef_bytes(t, OP_BEEF_MERGE, fields, 2, out, capacity, out_len);
}

static bendbsv_status impl_atomic_beef_decode(exec_target t, const uint8_t *pkg, size_t len,
    uint8_t subject[32], uint8_t *beef, size_t capacity, size_t *beef_len) {
    if (!subject || !valid_buf(beef, capacity) || !beef_len) return BENDBSV_BAD_ARGUMENT;
    uint8_t *reply = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    field input = {pkg, len};
    size_t count = 0;
    bendbsv_status status = impl_beef_bytes(t, OP_ATOMIC_DECODE, &input, 1,
        reply, BENDBSV_MAX_REPLY_BYTES, &count);
    if (status == BENDBSV_OK) {
        if (count <= 32) status = BENDBSV_WORKER_PROTOCOL;
        else {
            *beef_len = count - 32;
            if (*beef_len > capacity) status = BENDBSV_BUFFER_TOO_SMALL;
            else {
                memcpy(subject, reply, 32);
                memcpy(beef, reply + 32, *beef_len);
            }
        }
    }
    free(reply);
    return status;
}

static bendbsv_status impl_atomic_beef_encode(exec_target t, const uint8_t subject[32],
    const uint8_t *beef, size_t len, uint8_t *out, size_t capacity, size_t *out_len) {
    field fields[] = {{subject, 32}, {beef, len}};
    return impl_beef_bytes(t, OP_ATOMIC_ENCODE, fields, 2, out, capacity, out_len);
}

static void decode_chain_tip(const uint8_t *src, bendbsv_chain_tip *dst) {
    dst->height = read_le64(src);
    memcpy(dst->header_id, src + 8, 32);
    memcpy(dst->cumulative_work, src + 40, 32);
}

static bendbsv_status impl_header_chain_verify_mainnet_batch(exec_target target,
    const bendbsv_mainnet_state *prior, const uint8_t (*headers)[80],
    size_t count, bendbsv_chain_tip *tip, bendbsv_mainnet_state *next) {
    if (!valid_target(target) || !headers || count == 0 || !tip || !next)
        return BENDBSV_BAD_ARGUMENT;
    if (count > BENDBSV_MAX_HEADERS || (prior && prior->len > BENDBSV_MAX_MAINNET_STATE_BYTES))
        return BENDBSV_RESOURCE_LIMIT;

    field fields[1 + BENDBSV_MAX_HEADERS];
    fields[0] = prior ? (field){prior->bytes, prior->len} : (field){NULL, 0};
    for (size_t i = 0; i < count; ++i)
        fields[i + 1] = (field){headers[i], 80};

    uint8_t reply[BENDBSV_MAX_MAINNET_STATE_BYTES];
    size_t len = 0;
    bendbsv_status status = execute_raw(target, OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH, fields,
                                       count + 1, (size_t)-1, reply, sizeof reply, &len);
    if (status != BENDBSV_OK) return status;
    if (len < 117 || reply[72] != 1) return BENDBSV_WORKER_PROTOCOL;
    uint64_t height = read_le64(reply);
    size_t expected = 77 + 40 * (height >= 146 ? 147 : (size_t)height + 1);
    if (len != expected) return BENDBSV_WORKER_PROTOCOL;
    decode_chain_tip(reply, tip);
    memcpy(next->bytes, reply, len);
    next->len = len;
    return BENDBSV_OK;
}

static bendbsv_status impl_header_chain_verify_batch(exec_target t,
                                                     const bendbsv_chain_tip *tip,
                                                     const uint8_t (*headers)[80],
                                                     size_t header_count,
                                                     bendbsv_header_batch_result *result) {
    if (!valid_target(t) || !tip || (!headers && header_count) || header_count == 0 || !result)
        return BENDBSV_BAD_ARGUMENT;
    if (header_count > BENDBSV_MAX_HEADERS) return BENDBSV_RESOURCE_LIMIT;

    uint8_t height_le[8];
    le(height_le, 8, tip->height);
    field fields[HC_BATCH_BASE_FIELDS + BENDBSV_MAX_HEADERS];
    fields[0] = (field){height_le, 8};
    fields[1] = (field){tip->header_id, 32};
    fields[2] = (field){tip->cumulative_work, 32};
    for (size_t i = 0; i < header_count; ++i)
        fields[HC_BATCH_BASE_FIELDS + i] = (field){headers[i], 80};

    uint8_t out[112];
    size_t got = 0;
    bendbsv_status st = execute_raw(t, OP_HEADER_CHAIN_VERIFY_BATCH, fields,
                                    HC_BATCH_BASE_FIELDS + header_count, sizeof out,
                                    out, sizeof out, &got);
    if (st == BENDBSV_OK) {
        decode_chain_tip(out, &result->tip);
        result->added_count = read_le64(out + 72);
        memcpy(result->batch_work, out + 80, 32);
    }
    return st;
}

static bendbsv_status impl_header_chain_compare_fork(exec_target t,
                                                     const bendbsv_chain_tip *ancestor,
                                                     const uint8_t (*current_headers)[80],
                                                     size_t current_count,
                                                     const uint8_t (*candidate_headers)[80],
                                                     size_t candidate_count,
                                                     bendbsv_fork_decision *result) {
    if (!valid_target(t) || !ancestor ||
        (!current_headers && current_count) || (!candidate_headers && candidate_count) ||
        !result)
        return BENDBSV_BAD_ARGUMENT;
    if (current_count > BENDBSV_MAX_HEADERS || candidate_count > BENDBSV_MAX_HEADERS)
        return BENDBSV_RESOURCE_LIMIT;

    size_t total = HC_FORK_BASE_FIELDS + current_count + candidate_count;
    field *fields = (field *)malloc(sizeof(field) * total);
    if (!fields) return BENDBSV_WORKER_START_FAILED;

    uint8_t height_le[8];
    le(height_le, 8, ancestor->height);
    uint8_t counts[4];
    le(counts, 2, current_count);
    le(counts + 2, 2, candidate_count);
    size_t idx = 0;
    fields[idx++] = (field){height_le, 8};
    fields[idx++] = (field){ancestor->header_id, 32};
    fields[idx++] = (field){ancestor->cumulative_work, 32};
    fields[idx++] = (field){counts, 4};
    for (size_t i = 0; i < current_count; ++i)
        fields[idx++] = (field){current_headers[i], 80};
    for (size_t i = 0; i < candidate_count; ++i)
        fields[idx++] = (field){candidate_headers[i], 80};

    uint8_t out[145];
    size_t got = 0;
    bendbsv_status st = execute_raw(t, OP_HEADER_CHAIN_COMPARE_FORK, fields, idx,
                                    (size_t)-1, out, sizeof out, &got);
    free(fields);
    if (st != BENDBSV_OK) return st;
    if (got == 145 && out[0] == BENDBSV_FORK_KEEP_CURRENT) {
        memset(result, 0, sizeof *result);
        result->decision = BENDBSV_FORK_KEEP_CURRENT;
        decode_chain_tip(out + 1, &result->current_tip);
        decode_chain_tip(out + 73, &result->candidate_tip);
        return BENDBSV_OK;
    }
    if (got == 89 && out[0] == BENDBSV_FORK_REORG) {
        memset(result, 0, sizeof *result);
        result->decision = BENDBSV_FORK_REORG;
        result->common_ancestor_height = read_le64(out + 1);
        result->detached_count = read_le64(out + 9);
        decode_chain_tip(out + 17, &result->new_tip);
        return BENDBSV_OK;
    }
    return BENDBSV_WORKER_PROTOCOL;
}

static bendbsv_status impl_hash(exec_target t, uint8_t alg,
                                const uint8_t *data, size_t data_len,
                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || alg > BENDBSV_HASH_RIPEMD160 || !valid_buf(data, data_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (data_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    size_t expected = (alg == BENDBSV_HASH_SHA256 || alg == BENDBSV_HASH_HASH256) ? 32 : 20;
    field fields[2] = {{&alg, 1}, {data, data_len}};
    return execute_raw(t, OP_HASH, fields, 2, expected, out, out_cap, out_len);
}

static bendbsv_status impl_public_key_from_private(exec_target t,
                                                   const uint8_t priv[32],
                                                   uint8_t pub_out[33]) {
    if (!valid_target(t) || !priv || !pub_out) return BENDBSV_BAD_ARGUMENT;
    field fields[1] = {{priv, 32}};
    return execute_raw(t, OP_PUBKEY, fields, 1, 33, pub_out, 33, NULL);
}

static bendbsv_status impl_ecdsa_sign(exec_target t,
                                      const uint8_t digest[32],
                                      const uint8_t priv[32], uint8_t low_s,
                                      uint8_t *der_out, size_t der_cap,
                                      size_t *der_len) {
    if (!valid_target(t) || !digest || !priv || low_s > 1 || (!der_out && der_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    field fields[3] = {{&low_s, 1}, {digest, 32}, {priv, 32}};
    return execute_raw(t, OP_ECDSA_SIGN, fields, 3, (size_t)-1, der_out, der_cap, der_len);
}

static bendbsv_status impl_ecdsa_verify(exec_target t,
                                        const uint8_t digest[32],
                                        const uint8_t *der_sig, size_t der_len,
                                        const uint8_t *pub_sec, size_t pub_len,
                                        uint8_t low_s) {
    if (!valid_target(t) || !digest || !der_sig || der_len == 0 || !pub_sec ||
        (pub_len != 33 && pub_len != 65) || low_s > 1) return BENDBSV_BAD_ARGUMENT;
    if (der_len > 80) return BENDBSV_CRYPTO_INVALID;
    field fields[4] = {{&low_s, 1}, {digest, 32}, {der_sig, der_len}, {pub_sec, pub_len}};
    uint8_t flag = 0;
    bendbsv_status st = execute_raw(t, OP_ECDSA_VERIFY, fields, 4, 1, &flag, 1, NULL);
    if (st == BENDBSV_OK && flag != 1) return BENDBSV_WORKER_PROTOCOL;
    return st;
}

static bendbsv_status impl_brc42(exec_target t, uint8_t mode, const uint8_t priv[32],
                                  const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen,
                                  const uint8_t *digest, uint8_t *out, size_t cap, size_t *len) {
    if (!valid_target(t) || !priv || !pub || (plen != 33 && plen != 65) ||
        !valid_buf(inv, ilen) || (!out && cap) || (mode == 3 && !digest))
        return BENDBSV_BAD_ARGUMENT;
    if (ilen > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[5] = {{&mode, 1}, {priv, 32}, {pub, plen}, {inv, ilen}, {digest, 32}};
    return execute_raw(t, OP_BRC42, fields, mode == 3 ? 5 : 4,
                       mode == 3 ? (size_t)-1 : mode == 0 ? 32 : 33, out, cap, len);
}

static bendbsv_status impl_hmac_sha256(exec_target t,
                                       const uint8_t *key, size_t key_len,
                                       const uint8_t *data, size_t data_len,
                                       uint8_t mac_out[32]) {
    if (!valid_target(t) || !valid_buf(key, key_len) || !valid_buf(data, data_len) || !mac_out)
        return BENDBSV_BAD_ARGUMENT;
    if (key_len > BENDBSV_MAX_DATA_BYTES || data_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{key, key_len}, {data, data_len}};
    return execute_raw(t, OP_HMAC, fields, 2, 32, mac_out, 32, NULL);
}

static bendbsv_status impl_aes_gcm_encrypt(exec_target t,
                                           const uint8_t *key, size_t key_len,
                                           const uint8_t *iv, size_t iv_len,
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *pt, size_t pt_len,
                                           uint8_t tag_out[16],
                                           uint8_t *ct_out, size_t ct_cap) {
    if (!valid_target(t) || !key || (key_len != 16 && key_len != 24 && key_len != 32) ||
        !iv || iv_len == 0 || !valid_buf(aad, aad_len) || !valid_buf(pt, pt_len) ||
        !tag_out || (!ct_out && pt_len > 0)) return BENDBSV_BAD_ARGUMENT;
    if (iv_len > BENDBSV_MAX_DATA_BYTES || aad_len > BENDBSV_MAX_DATA_BYTES ||
        pt_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    if (ct_cap < pt_len) return BENDBSV_BUFFER_TOO_SMALL;
    uint8_t *tmp = (uint8_t *)malloc(16 + pt_len);
    if (!tmp) return BENDBSV_WORKER_START_FAILED;
    field fields[4] = {{key, key_len}, {iv, iv_len}, {aad, aad_len}, {pt, pt_len}};
    bendbsv_status st = execute_raw(t, OP_GCM_ENC, fields, 4, 16 + pt_len, tmp, 16 + pt_len, NULL);
    if (st == BENDBSV_OK) {
        memcpy(tag_out, tmp, 16);
        if (pt_len > 0) memcpy(ct_out, tmp + 16, pt_len);
    }
    free(tmp);
    return st;
}

static bendbsv_status impl_aes_gcm_decrypt(exec_target t,
                                           const uint8_t *key, size_t key_len,
                                           const uint8_t *iv, size_t iv_len,
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t tag[16],
                                           const uint8_t *ct, size_t ct_len,
                                           uint8_t *pt_out, size_t pt_cap) {
    if (!valid_target(t) || !key || (key_len != 16 && key_len != 24 && key_len != 32) ||
        !iv || iv_len == 0 || !valid_buf(aad, aad_len) || !tag || !valid_buf(ct, ct_len) ||
        (!pt_out && ct_len > 0)) return BENDBSV_BAD_ARGUMENT;
    if (iv_len > BENDBSV_MAX_DATA_BYTES || aad_len > BENDBSV_MAX_DATA_BYTES ||
        ct_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    if (pt_cap < ct_len) return BENDBSV_BUFFER_TOO_SMALL;
    field fields[5] = {{key, key_len}, {iv, iv_len}, {aad, aad_len}, {tag, 16}, {ct, ct_len}};
    return execute_raw(t, OP_GCM_DEC, fields, 5, ct_len, pt_out, pt_cap, NULL);
}

static bendbsv_status impl_hd_master(exec_target t,
                                     const uint8_t *seed, size_t seed_len,
                                     char *xprv_out, size_t xprv_cap,
                                     size_t *xprv_len) {
    if (!valid_target(t) || !valid_buf(seed, seed_len) || (!xprv_out && xprv_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (seed_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 0;
    field fields[2] = {{&sub, 1}, {seed, seed_len}};
    return execute_cstr(t, OP_HD, fields, 2, xprv_out, xprv_cap, xprv_len);
}

static bendbsv_status impl_hd_derive_child(exec_target t,
                                           const char *key_b58, uint32_t index,
                                           char *child_out, size_t child_cap,
                                           size_t *child_len) {
    if (!valid_target(t) || !key_b58 || (!child_out && child_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t klen = strlen(key_b58);
    if (klen > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 1;
    uint8_t idx[4];
    le(idx, 4, index);
    field fields[3] = {{&sub, 1}, {(const uint8_t *)key_b58, klen}, {idx, 4}};
    return execute_cstr(t, OP_HD, fields, 3, child_out, child_cap, child_len);
}

static bendbsv_status impl_hd_neuter(exec_target t, const char *xprv_b58,
                                     char *xpub_out, size_t xpub_cap,
                                     size_t *xpub_len) {
    if (!valid_target(t) || !xprv_b58 || (!xpub_out && xpub_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t klen = strlen(xprv_b58);
    if (klen > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 2;
    field fields[2] = {{&sub, 1}, {(const uint8_t *)xprv_b58, klen}};
    return execute_cstr(t, OP_HD, fields, 2, xpub_out, xpub_cap, xpub_len);
}

static bendbsv_status impl_mnemonic_from_entropy(exec_target t,
                                                 const uint8_t *entropy,
                                                 size_t entropy_len,
                                                 char *mnemonic_out,
                                                 size_t mnemonic_cap,
                                                 size_t *mnemonic_len) {
    if (!valid_target(t) || !valid_buf(entropy, entropy_len) || (!mnemonic_out && mnemonic_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (entropy_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 3;
    field fields[2] = {{&sub, 1}, {entropy, entropy_len}};
    return execute_cstr(t, OP_HD, fields, 2, mnemonic_out, mnemonic_cap, mnemonic_len);
}

static bendbsv_status impl_seed_from_mnemonic(exec_target t, uint8_t sub,
                                              const char *mnemonic,
                                              const uint8_t *passphrase,
                                              size_t passphrase_len,
                                              uint8_t seed_out[64]) {
    if (!valid_target(t) || !mnemonic || !valid_buf(passphrase, passphrase_len) || !seed_out)
        return BENDBSV_BAD_ARGUMENT;
    size_t mlen = strlen(mnemonic);
    if (mlen > BENDBSV_MAX_DATA_BYTES || passphrase_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[3] = {{&sub, 1}, {(const uint8_t *)mnemonic, mlen}, {passphrase, passphrase_len}};
    return execute_raw(t, OP_HD, fields, 3, 64, seed_out, 64, NULL);
}

static bendbsv_status impl_brc75_key_from_mnemonic(exec_target t,
                                                   const char *mnemonic,
                                                   const uint8_t *passphrase,
                                                   size_t passphrase_len,
                                                   uint8_t key_out[32]) {
    if (!valid_target(t) || !mnemonic || !valid_buf(passphrase, passphrase_len) || !key_out)
        return BENDBSV_BAD_ARGUMENT;
    size_t mlen = strlen(mnemonic);
    if (mlen > BENDBSV_MAX_DATA_BYTES || passphrase_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 5;
    field fields[3] = {{&sub, 1}, {(const uint8_t *)mnemonic, mlen}, {passphrase, passphrase_len}};
    return execute_raw(t, OP_HD, fields, 3, 32, key_out, 32, NULL);
}

/* BRC-140/157 recovery shares (OP_HD subops 7-11). Secrets are passed as
 * (ptr,len) pairs only and never logged; failures carry no payload. */
typedef struct { const uint8_t *data; size_t len; } share_field;

static int recovery_width_byte(int width, uint8_t *out) {
    if (width == -1) { *out = 0; return 1; }
    if (width == 16 || width == 20 || width == 24 || width == 28 || width == 32) { *out = (uint8_t)width; return 1; }
    return 0;
}

static bendbsv_status impl_split_recovery_shares(exec_target t,
                                                  const uint8_t *key, size_t key_len,
                                                  uint32_t n, uint32_t m,
                                                  const uint8_t *seed, size_t seed_len,
                                                  const uint8_t *tape, size_t tape_len,
                                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(key, key_len) || !valid_buf(seed, seed_len) ||
        !valid_buf(tape, tape_len) || key_len != 32 || seed_len != 64 ||
        tape_len == 0 || tape_len % 32 != 0 || n > 0xffff || m > 0xffff ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (m > 256 || tape_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 7;
    uint8_t nf[2], mf[2];
    le(nf, 2, n);
    le(mf, 2, m);
    field fields[6] = {{&sub, 1}, {key, key_len}, {nf, 2}, {mf, 2}, {seed, seed_len}, {tape, tape_len}};
    return execute_raw(t, OP_HD, fields, 6, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_reconstruct_recovery_shares(exec_target t,
                                                       const share_field *shares, size_t count,
                                                       uint8_t key_out[32]) {
    if (!valid_target(t) || !shares || count == 0 || !key_out) return BENDBSV_BAD_ARGUMENT;
    if (count > 256) return BENDBSV_RESOURCE_LIMIT;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(shares[i].data, shares[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (shares[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    }
    uint8_t sub = 8;
    field fields[257];
    fields[0] = (field){&sub, 1};
    for (size_t i = 0; i < count; ++i) fields[i + 1] = (field){shares[i].data, shares[i].len};
    return execute_raw(t, OP_HD, fields, count + 1, 32, key_out, 32, NULL);
}

static bendbsv_status impl_recover_entropy_mnemonic(exec_target t, uint8_t sub,
                                                    const char *tag,
                                                    const uint8_t *key, size_t key_len,
                                                    int width,
                                                    uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t wb = 0;
    if (!valid_target(t) || !tag || !valid_buf(key, key_len) || key_len != 32 ||
        !recovery_width_byte(width, &wb) || (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (strlen(tag) != 8) return BENDBSV_BAD_ARGUMENT;
    field fields[4] = {{&sub, 1}, {(const uint8_t *)tag, 8}, {key, key_len}, {&wb, 1}};
    return execute_raw(t, OP_HD, fields, 4, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_recover_mnemonic_cstr(exec_target t,
                                                 const char *tag,
                                                 const uint8_t *key, size_t key_len,
                                                 int width,
                                                 char *out, size_t out_cap, size_t *out_len) {
    uint8_t wb = 0;
    if (!valid_target(t) || !tag || !valid_buf(key, key_len) || key_len != 32 ||
        !recovery_width_byte(width, &wb) || !out) return BENDBSV_BAD_ARGUMENT;
    if (strlen(tag) != 8) return BENDBSV_BAD_ARGUMENT;
    uint8_t sub = 10;
    field fields[4] = {{&sub, 1}, {(const uint8_t *)tag, 8}, {key, key_len}, {&wb, 1}};
    return execute_cstr(t, OP_HD, fields, 4, out, out_cap, out_len);
}

static bendbsv_status impl_seed_from_recovery_shares(exec_target t,
                                                     const share_field *shares, size_t count,
                                                     int width,
                                                     const uint8_t *passphrase, size_t passphrase_len,
                                                     uint8_t seed_out[64]) {
    uint8_t wb = 0;
    if (!valid_target(t) || !shares || count == 0 || !valid_buf(passphrase, passphrase_len) ||
        !recovery_width_byte(width, &wb) || !seed_out) return BENDBSV_BAD_ARGUMENT;
    if (count > 256 || passphrase_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(shares[i].data, shares[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (shares[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    }
    uint8_t sub = 11;
    field fields[259];
    fields[0] = (field){&sub, 1};
    fields[1] = (field){&wb, 1};
    fields[2] = (field){passphrase, passphrase_len};
    for (size_t i = 0; i < count; ++i) fields[i + 3] = (field){shares[i].data, shares[i].len};
    return execute_raw(t, OP_HD, fields, count + 3, 64, seed_out, 64, NULL);
}

static bendbsv_status impl_p2pkh_lock_script(exec_target t,
                                             const uint8_t hash160[20],
                                             uint8_t script_out[25]) {
    if (!valid_target(t) || !hash160 || !script_out) return BENDBSV_BAD_ARGUMENT;
    uint8_t sub = 0;
    field fields[2] = {{&sub, 1}, {hash160, 20}};
    return execute_raw(t, OP_SCRIPT, fields, 2, 25, script_out, 25, NULL);
}

static bendbsv_status impl_p2pkh_unlock_script(exec_target t,
                                               const uint8_t *der_sig, size_t der_len,
                                               uint8_t sighash_type,
                                               const uint8_t *pub_sec, size_t pub_len,
                                               uint8_t *script_out, size_t script_cap,
                                               size_t *script_len) {
    if (!valid_target(t) || !der_sig || der_len == 0 || !pub_sec ||
        (pub_len != 33 && pub_len != 65) || (!script_out && script_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (der_len > 80) return BENDBSV_INVALID_FORMAT;
    uint8_t sub = 1;
    field fields[4] = {{&sub, 1}, {&sighash_type, 1}, {der_sig, der_len}, {pub_sec, pub_len}};
    return execute_raw(t, OP_SCRIPT, fields, 4, (size_t)-1, script_out, script_cap, script_len);
}

static bendbsv_status impl_asm_encode(exec_target t,
                                      const uint8_t *script, size_t script_len,
                                      char *asm_out, size_t asm_cap,
                                      size_t *asm_len) {
    if (!valid_target(t) || !valid_buf(script, script_len) || (!asm_out && asm_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 2;
    field fields[2] = {{&sub, 1}, {script, script_len}};
    return execute_cstr(t, OP_SCRIPT, fields, 2, asm_out, asm_cap, asm_len);
}

static bendbsv_status impl_asm_decode(exec_target t, const char *asm_text,
                                      uint8_t *script_out, size_t script_cap,
                                      size_t *script_len) {
    if (!valid_target(t) || !asm_text || (!script_out && script_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t len = strlen(asm_text);
    if (len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 3;
    field fields[2] = {{&sub, 1}, {(const uint8_t *)asm_text, len}};
    return execute_raw(t, OP_SCRIPT, fields, 2, (size_t)-1, script_out, script_cap, script_len);
}

/* W6-D BRC-16 Base58Check addresses (OP_SCRIPT subops 4-7). */
static bendbsv_status impl_p2pkh_address_encode(exec_target t, uint8_t network,
                                                const uint8_t hash160[20],
                                                char *address_out,
                                                size_t address_cap,
                                                size_t *address_len) {
    if (!valid_target(t) || !hash160 || network > 1 ||
        (!address_out && address_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    uint8_t sub = 4;
    field fields[3] = {{&sub, 1}, {&network, 1}, {hash160, 20}};
    return execute_cstr(t, OP_SCRIPT, fields, 3, address_out, address_cap, address_len);
}

static bendbsv_status impl_p2pkh_address_decode(exec_target t,
                                                const char *address,
                                                size_t address_len,
                                                int network,
                                                uint8_t pubkey_hash_out[20],
                                                uint8_t locking_script_out[25],
                                                uint8_t *detected_network_out) {
    if (!valid_target(t) || !valid_buf((const uint8_t *)address, address_len) ||
        (network != -1 && network != 0 && network != 1) ||
        (!pubkey_hash_out && !locking_script_out))
        return BENDBSV_BAD_ARGUMENT;
    if (address_len > 35) return BENDBSV_TOO_LONG;
    uint8_t payload[46];
    bendbsv_status st;
    if (network >= 0) {
        uint8_t sub = 5;
        uint8_t net = (uint8_t)network;
        field fields[3] = {{&sub, 1}, {&net, 1},
                           {(const uint8_t *)address, address_len}};
        st = execute_raw(t, OP_SCRIPT, fields, 3, 46, payload, sizeof payload, NULL);
        if (st == BENDBSV_OK) {
            if (detected_network_out)
                *detected_network_out = payload[0] == 0 ? 0 : 1;
            if (pubkey_hash_out) memcpy(pubkey_hash_out, payload + 1, 20);
            if (locking_script_out) memcpy(locking_script_out, payload + 21, 25);
        }
        return st;
    }
    {
        uint8_t sub = 6;
        field fields[2] = {{&sub, 1}, {(const uint8_t *)address, address_len}};
        st = execute_raw(t, OP_SCRIPT, fields, 2, 21, payload, 21, NULL);
        if (st == BENDBSV_OK) {
            if (detected_network_out)
                *detected_network_out = payload[0] == 0 ? 0 : 1;
            if (pubkey_hash_out) memcpy(pubkey_hash_out, payload + 1, 20);
            if (locking_script_out)
                st = impl_p2pkh_lock_script(t, payload + 1, locking_script_out);
        }
        return st;
    }
}

static bendbsv_status impl_p2pkh_locking_script_to_address(
                                            exec_target t, uint8_t network,
                                            const uint8_t *script,
                                            size_t script_len,
                                            char *address_out,
                                            size_t address_cap,
                                            size_t *address_len) {
    if (!valid_target(t) || !valid_buf(script, script_len) || network > 1 ||
        (!address_out && address_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 7;
    field fields[3] = {{&sub, 1}, {&network, 1}, {script, script_len}};
    return execute_cstr(t, OP_SCRIPT, fields, 3, address_out, address_cap, address_len);
}

/* Wave 7 P05 BRC-12 transaction frame (OP_TX_FRAME modes 0/1/2). */
static bendbsv_status impl_tx_frame(exec_target t, uint8_t mode,
                                    const uint8_t *input, size_t input_len,
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len) {
    if (!valid_target(t) || !valid_buf(input, input_len) || mode > 2 ||
        (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (input_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{&mode, 1}, {input, input_len}};
    return execute_raw(t, OP_TX_FRAME, fields, 2, (size_t)-1, out, out_cap, out_len);
}

/* BRC-74 standalone BUMP operations (OP_BUMP modes 0..4, bsv-av1e.52). */
static bendbsv_status impl_bump_validate(exec_target t,
                                         const uint8_t *bump, size_t bump_len,
                                         uint64_t *block_height_out,
                                         uint8_t *tree_height_out,
                                         uint8_t root_out[32]) {
    if (!valid_target(t) || !valid_buf(bump, bump_len) || !block_height_out ||
        !tree_height_out || !root_out)
        return BENDBSV_BAD_ARGUMENT;
    if (bump_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode = 0;
    field fields[2] = {{&mode, 1}, {bump, bump_len}};
    uint8_t payload[41];
    size_t plen = 0;
    bendbsv_status rc = execute_raw(t, OP_BUMP, fields, 2, 41, payload, sizeof payload, &plen);
    if (rc != BENDBSV_OK) return rc;
    if (plen != 41) return BENDBSV_WORKER_PROTOCOL;
    *block_height_out = read_le64(payload);
    *tree_height_out = payload[8];
    memcpy(root_out, payload + 9, 32);
    return BENDBSV_OK;
}

static bendbsv_status impl_bump_combine(exec_target t,
                                        const uint8_t *left, size_t left_len,
                                        const uint8_t *right, size_t right_len,
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len) {
    if (!valid_target(t) || !valid_buf(left, left_len) || !valid_buf(right, right_len) ||
        (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (left_len > BENDBSV_MAX_RAW_BYTES || right_len > BENDBSV_MAX_RAW_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode = 1;
    field fields[3] = {{&mode, 1}, {left, left_len}, {right, right_len}};
    return execute_raw(t, OP_BUMP, fields, 3, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_bump_to_json(exec_target t,
                                        const uint8_t *bump, size_t bump_len,
                                        char *out, size_t out_cap,
                                        size_t *out_len) {
    if (!valid_target(t) || !valid_buf(bump, bump_len) || (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (bump_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode = 2;
    field fields[2] = {{&mode, 1}, {bump, bump_len}};
    return execute_cstr(t, OP_BUMP, fields, 2, out, out_cap, out_len);
}

static bendbsv_status impl_bump_bytes(exec_target t, uint8_t mode,
                                      const uint8_t *input, size_t input_len,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len) {
    if (!valid_target(t) || !valid_buf(input, input_len) || (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (input_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{&mode, 1}, {input, input_len}};
    return execute_raw(t, OP_BUMP, fields, 2, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_sighash_digest(exec_target t,
                                          const uint8_t *raw_tx, size_t raw_len,
                                          uint32_t input_index,
                                          uint64_t source_satoshis,
                                          const uint8_t *subscript,
                                          size_t subscript_len,
                                          uint32_t sighash_scope,
                                          uint8_t digest_out[32]) {
    if (!valid_target(t) || !valid_buf(raw_tx, raw_len) ||
        !valid_buf(subscript, subscript_len) || !digest_out) return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES || subscript_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[8];
    le(meta, 4, input_index);
    le(meta + 4, 4, sighash_scope);
    uint8_t sat[8];
    le(sat, 8, source_satoshis);
    field fields[4] = {{meta, 8}, {sat, 8}, {subscript, subscript_len}, {raw_tx, raw_len}};
    return execute_raw(t, OP_SIGHASH, fields, 4, 32, digest_out, 32, NULL);
}

static bendbsv_status impl_beef_source_outputs(exec_target t, const uint8_t *beef, size_t beef_len,
    const uint8_t *points, size_t count, uint8_t *out, size_t cap, size_t *olen)
{
    if (!valid_target(t) || !valid_buf(beef, beef_len) || !points || count == 0 || (!out && cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (count > BENDBSV_MAX_BUILD_SOURCES || beef_len > BENDBSV_MAX_RECEIPT_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[] = {{beef, beef_len}, {points, count * 36}};
    return execute_raw(t, OP_BEEF_SOURCE_OUTPUTS, fields, 2, (size_t)-1, out, cap, olen);
}

static bendbsv_status impl_build_tx(exec_target t, uint8_t distribution, size_t required_count,
                                    const bendbsv_build_tx_request *req,
                                    bendbsv_build_tx_result *meta_out,
                                    uint8_t *raw_tx_out, size_t raw_tx_cap,
                                    size_t *raw_tx_len) {
    if (!valid_target(t) || !req || !meta_out || req->has_change > 1 ||
        !valid_buf(req->change_script, req->change_script_len) ||
        !valid_buf(req->secret, req->secret_len) ||
        (!req->sources && req->source_count) || (!req->recipients && req->recipient_count) ||
        (!raw_tx_out && raw_tx_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (req->source_count > BENDBSV_MAX_BUILD_SOURCES ||
        req->recipient_count > BENDBSV_MAX_BUILD_RECIPIENTS ||
        req->secret_len > BENDBSV_MAX_DATA_BYTES ||
        req->change_script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;

    if (required_count > req->source_count) return BENDBSV_BAD_ARGUMENT;

    uint8_t meta[25];
    le(meta + 0, 4, req->version);
    le(meta + 4, 4, req->locktime);
    le(meta + 8, 4, req->sat_per_kb);
    le(meta + 12, 8, req->dust_floor);
    meta[20] = req->max_attempts;
    meta[21] = req->has_change;
    meta[22] = distribution;
    le(meta + 23, 2, required_count);

    uint8_t counts[4];
    le(counts, 2, req->source_count);
    le(counts + 2, 2, req->recipient_count);

    uint8_t src_metas[BENDBSV_MAX_BUILD_SOURCES][52];
    uint8_t rcp_sats[BENDBSV_MAX_BUILD_RECIPIENTS][8];
    size_t max_build_fields = BUILD_BASE_FIELDS + req->source_count * 3 + req->recipient_count * 2;
    field *fields = (field *)malloc(sizeof(field) * max_build_fields);
    if (!fields) return BENDBSV_WORKER_START_FAILED;
    size_t idx = 0;
    fields[idx++] = (field){meta, required_count ? sizeof meta : (distribution ? 23u : 22u)};
    fields[idx++] = (field){req->secret, req->secret_len};
    fields[idx++] = (field){req->change_script, req->change_script_len};
    fields[idx++] = (field){counts, sizeof counts};

    for (size_t i = 0; i < req->source_count; ++i) {
        const bendbsv_funding_input *s = &req->sources[i];
        if (!valid_buf(s->locking_script, s->locking_script_len) ||
            !valid_buf(s->group_key, s->group_key_len)) {
            free(fields);
            return BENDBSV_BAD_ARGUMENT;
        }
        if (s->locking_script_len > BENDBSV_MAX_DATA_BYTES ||
            s->group_key_len > BENDBSV_MAX_DATA_BYTES) {
            free(fields);
            return BENDBSV_RESOURCE_LIMIT;
        }
        memcpy(src_metas[i], s->txid, 32);
        le(src_metas[i] + 32, 4, s->vout);
        le(src_metas[i] + 36, 8, s->satoshis);
        le(src_metas[i] + 44, 4, s->unlocking_size);
        le(src_metas[i] + 48, 4, s->sequence);
        fields[idx++] = (field){src_metas[i], 52};
        fields[idx++] = (field){s->locking_script, s->locking_script_len};
        fields[idx++] = (field){s->group_key, s->group_key_len};
    }

    for (size_t i = 0; i < req->recipient_count; ++i) {
        const bendbsv_recipient *r = &req->recipients[i];
        if (!valid_buf(r->locking_script, r->locking_script_len)) {
            free(fields);
            return BENDBSV_BAD_ARGUMENT;
        }
        if (r->locking_script_len > BENDBSV_MAX_DATA_BYTES) {
            free(fields);
            return BENDBSV_RESOURCE_LIMIT;
        }
        le(rcp_sats[i], 8, r->satoshis);
        fields[idx++] = (field){rcp_sats[i], 8};
        fields[idx++] = (field){r->locking_script, r->locking_script_len};
    }

    uint8_t *tmp = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!tmp) {
        free(fields);
        return BENDBSV_WORKER_START_FAILED;
    }
    size_t got = 0;
    bendbsv_status st = execute_raw(t, OP_BUILD_TX, fields, idx, (size_t)-1,
                                    tmp, BENDBSV_MAX_REPLY_BYTES, &got);
    free(fields);
    if (st != BENDBSV_OK) {
        free(tmp);
        return st;
    }
    if (got < 36) {
        free(tmp);
        return BENDBSV_WORKER_PROTOCOL;
    }
    size_t tx_len = got - 36;
    if (raw_tx_len) *raw_tx_len = tx_len;
    if (tx_len > raw_tx_cap) {
        free(tmp);
        return BENDBSV_BUFFER_TOO_SMALL;
    }

    meta_out->fee = read_le64(tmp + 0);
    meta_out->change = read_le64(tmp + 8);
    meta_out->input_total = read_le64(tmp + 16);
    meta_out->output_total = read_le64(tmp + 24);
    meta_out->signed_size = read_le(tmp + 32, 4);
    if (tx_len > 0) memcpy(raw_tx_out, tmp + 36, tx_len);
    free(tmp);
    return BENDBSV_OK;
}

static bendbsv_status impl_brc43_derive(exec_target t,
                                        uint8_t security_level,
                                        const char *protocol_name,
                                        const char *key_id, size_t klen,
                                        uint8_t counterparty_mode,
                                        const uint8_t *counterparty_pub,
                                        size_t counterparty_pub_len,
                                        uint8_t for_self,
                                        uint8_t want_private,
                                        const uint8_t priv[32],
                                        uint8_t *out, size_t out_cap,
                                        size_t *out_len) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2
            ? (counterparty_pub_len != 33 && counterparty_pub_len != 65)
            : counterparty_pub_len != 0) ||
        for_self > 1 || want_private > 1 || !priv || (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[4] = {security_level, counterparty_mode, for_self, want_private};
    field fields[5] = {
        {meta, 4}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len}
    };
    size_t expected = want_private ? 32 : 33;
    return execute_raw(t, OP_BRC43, fields, 5, expected, out, out_cap, out_len);
}

static bendbsv_status impl_brc3_create_signature(exec_target t,
                                                 uint8_t security_level,
                                                 const char *protocol_name,
                                                 const char *key_id,
                                                 uint8_t counterparty_mode,
                                                 const uint8_t *counterparty_pub,
                                                 size_t counterparty_pub_len,
                                                 uint8_t is_direct_hash,
                                                 const uint8_t *payload,
                                                 size_t payload_len,
                                                 const uint8_t priv[32],
                                                 uint8_t *sig_out, size_t sig_cap,
                                                 size_t *sig_len) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        is_direct_hash > 1 || !valid_buf(payload, payload_len) || !priv ||
        (!sig_out && sig_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        payload_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[4] = {0, security_level, counterparty_mode, is_direct_hash};
    field fields[6] = {
        {meta, 4}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {payload, payload_len}
    };
    return execute_raw(t, OP_BRC3, fields, 6, (size_t)-1, sig_out, sig_cap, sig_len);
}

static bendbsv_status impl_brc3_verify_signature(exec_target t,
                                                 uint8_t security_level,
                                                 const char *protocol_name,
                                                 const char *key_id,
                                                 uint8_t counterparty_mode,
                                                 const uint8_t *counterparty_pub,
                                                 size_t counterparty_pub_len,
                                                 uint8_t for_self,
                                                 uint8_t is_direct_hash,
                                                 const uint8_t *payload,
                                                 size_t payload_len,
                                                 const uint8_t *signature,
                                                 size_t signature_len,
                                                 const uint8_t priv[32]) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        for_self > 1 || is_direct_hash > 1 || !valid_buf(payload, payload_len) ||
        !valid_buf(signature, signature_len) || !priv)
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        payload_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    if (signature_len > 128) return BENDBSV_INVALID_FORMAT;
    uint8_t meta[5] = {1, security_level, counterparty_mode, is_direct_hash, for_self};
    field fields[7] = {
        {meta, 5}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {payload, payload_len}, {signature, signature_len}
    };
    uint8_t ok = 0;
    bendbsv_status st = execute_raw(t, OP_BRC3, fields, 7, 1, &ok, 1, NULL);
    if (st != BENDBSV_OK) return st;
    return ok == 1 ? BENDBSV_OK : BENDBSV_WORKER_PROTOCOL;
}

static bendbsv_status impl_brc2_encrypt(exec_target t,
                                        uint8_t security_level,
                                        const char *protocol_name,
                                        const char *key_id,
                                        uint8_t counterparty_mode,
                                        const uint8_t *counterparty_pub,
                                        size_t counterparty_pub_len,
                                        const uint8_t *iv, size_t iv_len,
                                        const uint8_t *plaintext,
                                        size_t plaintext_len,
                                        const uint8_t priv[32],
                                        uint8_t *ct_out, size_t ct_cap,
                                        size_t *ct_len) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        !valid_buf(iv, iv_len) || !valid_buf(plaintext, plaintext_len) || !priv ||
        (!ct_out && ct_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        plaintext_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    if (iv_len > 64) return BENDBSV_INVALID_FORMAT;
    uint8_t meta[3] = {0, security_level, counterparty_mode};
    field fields[7] = {
        {meta, 3}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {iv, iv_len}, {plaintext, plaintext_len}
    };
    return execute_raw(t, OP_BRC2, fields, 7, (size_t)-1, ct_out, ct_cap, ct_len);
}

static bendbsv_status impl_brc2_decrypt(exec_target t,
                                        uint8_t security_level,
                                        const char *protocol_name,
                                        const char *key_id,
                                        uint8_t counterparty_mode,
                                        const uint8_t *counterparty_pub,
                                        size_t counterparty_pub_len,
                                        const uint8_t *ciphertext,
                                        size_t ciphertext_len,
                                        const uint8_t priv[32],
                                        uint8_t *pt_out, size_t pt_cap,
                                        size_t *pt_len) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        !valid_buf(ciphertext, ciphertext_len) || !priv ||
        (!pt_out && pt_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        ciphertext_len > BENDBSV_MAX_REPLY_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[3] = {1, security_level, counterparty_mode};
    field fields[6] = {
        {meta, 3}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {ciphertext, ciphertext_len}
    };
    return execute_raw(t, OP_BRC2, fields, 6, (size_t)-1, pt_out, pt_cap, pt_len);
}

static bendbsv_status impl_brc2_create_hmac(exec_target t,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            const uint8_t *data, size_t data_len,
                                            const uint8_t priv[32],
                                            uint8_t hmac_out[32]) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        !valid_buf(data, data_len) || !priv || !hmac_out)
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        data_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[3] = {2, security_level, counterparty_mode};
    field fields[6] = {
        {meta, 3}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {data, data_len}
    };
    return execute_raw(t, OP_BRC2, fields, 6, 32, hmac_out, 32, NULL);
}

static bendbsv_status impl_brc2_verify_hmac(exec_target t,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            const uint8_t *data, size_t data_len,
                                            const uint8_t *hmac, size_t hmac_len,
                                            const uint8_t priv[32]) {
    if (!valid_target(t) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        (counterparty_mode == 2 ? counterparty_pub_len != 33 : counterparty_pub_len != 0) ||
        !valid_buf(data, data_len) || !valid_buf(hmac, hmac_len) || !priv)
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES ||
        data_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    if (hmac_len > 64) return BENDBSV_INVALID_FORMAT;
    uint8_t meta[3] = {3, security_level, counterparty_mode};
    field fields[7] = {
        {meta, 3}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len},
        {data, data_len}, {hmac, hmac_len}
    };
    uint8_t ok = 0;
    bendbsv_status st = execute_raw(t, OP_BRC2, fields, 7, 1, &ok, 1, NULL);
    if (st != BENDBSV_OK) return st;
    return ok == 1 ? BENDBSV_OK : BENDBSV_WORKER_PROTOCOL;
}

static bendbsv_status impl_brc77_sign(exec_target t,
                                      uint8_t designated,
                                      const uint8_t signer_priv[32],
                                      const uint8_t *verifier_pub,
                                      size_t verifier_pub_len,
                                      const uint8_t key_id[32],
                                      const uint8_t *message, size_t message_len,
                                      uint8_t *env_out, size_t env_cap,
                                      size_t *env_len) {
    if (!valid_target(t) || designated > 1 || !signer_priv ||
        !valid_buf(verifier_pub, verifier_pub_len) ||
        (designated && verifier_pub_len != 33) || (!designated && verifier_pub_len != 0) ||
        !key_id || !valid_buf(message, message_len) || (!env_out && env_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (message_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[5] = {
        {&designated, 1}, {signer_priv, 32}, {verifier_pub, verifier_pub_len},
        {key_id, 32}, {message, message_len}
    };
    return execute_raw(t, OP_BRC77_SIGN, fields, 5, (size_t)-1, env_out, env_cap, env_len);
}

static bendbsv_status impl_brc77_verify(exec_target t,
                                        const uint8_t *envelope, size_t env_len,
                                        const uint8_t *message, size_t message_len,
                                        const uint8_t *recipient_priv,
                                        size_t recipient_priv_len,
                                        uint8_t signer_pub_out[33]) {
    if (!valid_target(t) || !valid_buf(envelope, env_len) ||
        !valid_buf(message, message_len) || !valid_buf(recipient_priv, recipient_priv_len) ||
        (recipient_priv_len != 0 && recipient_priv_len != 32) || !signer_pub_out)
        return BENDBSV_BAD_ARGUMENT;
    if (env_len > BENDBSV_MAX_DATA_BYTES || message_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[3] = {{envelope, env_len}, {message, message_len}, {recipient_priv, recipient_priv_len}};
    return execute_raw(t, OP_BRC77_VERIFY, fields, 3, 33, signer_pub_out, 33, NULL);
}

static bendbsv_status impl_brc78_encrypt(exec_target t,
                                         const uint8_t sender_priv[32],
                                         const uint8_t recipient_pub[33],
                                         const uint8_t key_id[32],
                                         const uint8_t iv[32],
                                         const uint8_t *plaintext, size_t pt_len,
                                         uint8_t *env_out, size_t env_cap,
                                         size_t *env_len) {
    if (!valid_target(t) || !sender_priv || !recipient_pub || !key_id || !iv ||
        !valid_buf(plaintext, pt_len) || (!env_out && env_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (pt_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[5] = {
        {sender_priv, 32}, {recipient_pub, 33}, {key_id, 32}, {iv, 32}, {plaintext, pt_len}
    };
    return execute_raw(t, OP_BRC78_ENC, fields, 5, (size_t)-1, env_out, env_cap, env_len);
}

static bendbsv_status impl_brc78_decrypt(exec_target t,
                                         const uint8_t *envelope, size_t env_len,
                                         const uint8_t recipient_priv[32],
                                         uint8_t sender_pub_out[33],
                                         uint8_t *pt_out, size_t pt_cap,
                                         size_t *pt_len) {
    if (!valid_target(t) || !valid_buf(envelope, env_len) || !recipient_priv ||
        !sender_pub_out || (!pt_out && pt_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (env_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t *tmp = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!tmp) return BENDBSV_WORKER_START_FAILED;
    size_t got = 0;
    field fields[2] = {{envelope, env_len}, {recipient_priv, 32}};
    bendbsv_status st = execute_raw(t, OP_BRC78_DEC, fields, 2, (size_t)-1,
                                    tmp, BENDBSV_MAX_REPLY_BYTES, &got);
    if (st != BENDBSV_OK) {
        free(tmp);
        return st;
    }
    if (got < 33) {
        free(tmp);
        return BENDBSV_WORKER_PROTOCOL;
    }
    size_t plen = got - 33;
    if (pt_len) *pt_len = plen;
    if (plen > pt_cap) {
        free(tmp);
        return BENDBSV_BUFFER_TOO_SMALL;
    }
    memcpy(sender_pub_out, tmp, 33);
    if (plen > 0) memcpy(pt_out, tmp + 33, plen);
    free(tmp);
    return BENDBSV_OK;
}

static bendbsv_status impl_tx_input_outpoints(exec_target t, const uint8_t *raw, size_t raw_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(raw, raw_len) || !valid_buf(out, out_cap) || !out_len)
        return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field field_raw[] = {{raw, raw_len}};
    return execute_raw(t, OP_TX_INPUT_OUTPOINTS, field_raw, 1, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status sparse_wallet_action(exec_target target, uint8_t op, const field *prefix,
    size_t prefix_count, const bendbsv_sparse_spv_options *o,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(target) || !valid_buf(out, out_cap) || !out_len || !o ||
        o->mode != (op != OP_WALLET_CREATE_SPARSE) || o->script_flags > 63 ||
        o->has_finality > 1 || (o->header_count && !o->headers)) return BENDBSV_BAD_ARGUMENT;
    if (o->script_work > BENDBSV_MAX_SCRIPT_WORK || o->header_count > BENDBSV_MAX_HEADERS)
        return BENDBSV_RESOURCE_LIMIT;
    for (size_t i = 0; i < prefix_count; ++i)
        if (!valid_buf(prefix[i].bytes, prefix[i].len)) return BENDBSV_BAD_ARGUMENT;

    uint8_t meta[5] = {o->mode, o->has_finality, o->script_flags};
    le(meta + 3, 2, o->script_work);
    uint8_t fee[8], height[8], mtp[8], heights[BENDBSV_MAX_HEADERS][8];
    le(fee, 8, o->minimum_fee);
    le(height, 8, o->finality_height);
    le(mtp, 8, o->finality_mtp);
    field fields[WALLET_CREATE_SPARSE_FIELDS + 3 * BENDBSV_MAX_HEADERS];
    memcpy(fields, prefix, prefix_count * sizeof *prefix);
    size_t count = prefix_count;
    fields[count++] = (field){meta, 5};
    fields[count++] = (field){fee, 8};
    fields[count++] = (field){height, 8};
    fields[count++] = (field){mtp, 8};
    for (size_t i = 0; i < o->header_count; ++i) {
        le(heights[i], 8, o->headers[i].height);
        fields[count++] = (field){heights[i], 8};
        fields[count++] = (field){o->headers[i].id, 32};
        fields[count++] = (field){o->headers[i].header, 80};
    }
    return execute_raw(target, op, fields, count, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_create_action_at_heights(exec_target t,
    const uint8_t *state, size_t state_len,
    const uint8_t *ref, size_t ref_len, const uint8_t *draft, size_t draft_len,
    const uint8_t *payload, size_t payload_len, const uint8_t *beef, size_t beef_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (state_len > BENDBSV_MAX_REPLY_BYTES || draft_len > BENDBSV_MAX_RAW_BYTES ||
        beef_len > BENDBSV_MAX_RECEIPT_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field prefix[] = {{state, state_len}, {ref, ref_len}, {draft, draft_len},
        {payload, payload_len}, {beef, beef_len}};
    return sparse_wallet_action(t, OP_WALLET_CREATE_SPARSE, prefix, 5, options, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_internalize_action_at_heights(exec_target t,
    const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t beef_len, const uint8_t priv[32], const uint8_t *specs, size_t specs_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (state_len > BENDBSV_MAX_REPLY_BYTES || beef_len > BENDBSV_MAX_RECEIPT_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field prefix[] = {{state, state_len}, {beef, beef_len}, {priv, 32}, {specs, specs_len}};
    return sparse_wallet_action(t, OP_WALLET_INTERNALIZE_SPARSE, prefix, 4, options, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_color207(exec_target t, const bendbsv_color_field *args,
    size_t count, uint8_t *out, size_t cap, size_t *len) {
    if (!valid_target(t) || !args || !valid_buf(out, cap) || !len ||
        (count != 2 && count != 7 && count != 9 && count != 15)) return BENDBSV_BAD_ARGUMENT;
    field fields[15];
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(args[i].bytes, args[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (args[i].len > (i == 7 ? BENDBSV_MAX_RAW_BYTES : i == 1 ? 2048u : 512u)) return BENDBSV_RESOURCE_LIMIT;
        fields[i] = (field){args[i].bytes, args[i].len};
    }
    if (args[0].len != 2) return BENDBSV_BAD_ARGUMENT;
    return execute_raw(t, OP_WALLET_COLOR207, fields, count, (size_t)-1, out, cap, len);
}

static bendbsv_status impl_wallet_nosend(exec_target t, uint8_t action, const bendbsv_nosend_field *args,
    size_t arg_count, uint8_t *out, size_t cap, size_t *len) {
    if (!valid_target(t) || !args || !valid_buf(out, cap) || !len ||
        action > BENDBSV_NOSEND_RELEASE_HELD) return BENDBSV_BAD_ARGUMENT;
    if (arg_count >= MAX_FIELDS) return BENDBSV_RESOURCE_LIMIT;
    const int sparse = action == BENDBSV_NOSEND_SEAL || action == BENDBSV_NOSEND_PREPARE ||
                       (action >= BENDBSV_NOSEND_COMPLETE && action <= BENDBSV_NOSEND_COMPLETE_CALLERS) ||
                       action == BENDBSV_NOSEND_PLAN_BATCH || action == BENDBSV_NOSEND_PLAN_DELIVERY ||
                       action == BENDBSV_NOSEND_JOIN_DELIVERY || action == BENDBSV_NOSEND_SIGN_CHILD ||
                       action == BENDBSV_NOSEND_SIGN_DELIVERY_CHILD;
    if (sparse) {
        const size_t fixed = (action == BENDBSV_NOSEND_COMPLETE || action == BENDBSV_NOSEND_COMPLETE_CALLERS)
            ? 10 : action == BENDBSV_NOSEND_QUOTE_CALLERS ? 15 : action == BENDBSV_NOSEND_PLAN_BATCH ? 11 :
            action == BENDBSV_NOSEND_PLAN_DELIVERY ? 12 : action == BENDBSV_NOSEND_SIGN_DELIVERY_CHILD ? 17 :
            (action == BENDBSV_NOSEND_JOIN_DELIVERY || action == BENDBSV_NOSEND_SIGN_CHILD) ? 14 : 19;
        if (arg_count < fixed) return BENDBSV_BAD_ARGUMENT;
        const size_t extra = (arg_count - fixed) % 3;
        if (extra && (extra != 1 || action < BENDBSV_NOSEND_PLAN_BATCH ||
            (action > BENDBSV_NOSEND_PLAN_BATCH && action < BENDBSV_NOSEND_PLAN_DELIVERY))) return BENDBSV_BAD_ARGUMENT;
        if (arg_count > fixed + extra + 3 * BENDBSV_MAX_HEADERS) return BENDBSV_RESOURCE_LIMIT;
    } else if (arg_count != ((action == BENDBSV_NOSEND_DESCRIBE_TOKENS || action == BENDBSV_NOSEND_RELEASE_HELD) ? 2u : action == BENDBSV_NOSEND_QUOTE ? 8u :
                             action == BENDBSV_NOSEND_ADVANCE || action == BENDBSV_NOSEND_LIFECYCLE_MESSAGE || action == BENDBSV_NOSEND_MERGE ? 5u :
                             action == BENDBSV_NOSEND_BEGIN_PUBLICATION ? 6u : 4u)) {
        return BENDBSV_BAD_ARGUMENT;
    }
    field fields[MAX_FIELDS] = {{&action, 1}};
    for (size_t i = 0; i < arg_count; ++i) {
        if (!valid_buf(args[i].bytes, args[i].len)) return BENDBSV_BAD_ARGUMENT;
        fields[i + 1] = (field){args[i].bytes, args[i].len};
    }
    return execute_raw(t, OP_WALLET_NOSEND, fields, arg_count + 1, (size_t)-1, out, cap, len);
}

static bendbsv_status impl_wallet_observe_mined(exec_target t,
    const uint8_t *state, size_t state_len, const uint8_t *atomic, size_t atomic_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (state_len > BENDBSV_MAX_REPLY_BYTES || atomic_len > BENDBSV_MAX_RECEIPT_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    const field prefix[] = {{state, state_len}, {atomic, atomic_len}};
    return sparse_wallet_action(t, OP_WALLET_OBSERVE_MINED, prefix, 2, options, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_reconcile_chain(exec_target t,
    const uint8_t *state, size_t state_len, uint64_t tip,
    const bendbsv_canonical_header *headers, size_t header_count,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(out, out_cap) ||
        !out_len || (header_count && !headers)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || header_count > BENDBSV_MAX_HEADERS)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t tip_bytes[8], heights[BENDBSV_MAX_HEADERS][8];
    le(tip_bytes, 8, tip);
    field fields[WALLET_RECONCILE_CHAIN_FIELDS + 3 * BENDBSV_MAX_HEADERS] = {{state, state_len}, {tip_bytes, 8}};
    size_t count = WALLET_RECONCILE_CHAIN_FIELDS;
    for (size_t i = 0; i < header_count; ++i) {
        le(heights[i], 8, headers[i].height);
        fields[count++] = (field){heights[i], 8};
        fields[count++] = (field){headers[i].id, 32};
        fields[count++] = (field){headers[i].header, 80};
    }
    return execute_raw(t, OP_WALLET_RECONCILE_CHAIN, fields, count, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_balance_breakdown(exec_target t,
    const uint8_t *state, size_t state_len, const uint8_t *basket, size_t basket_len,
    uint64_t *confirmed, uint64_t *pending) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(basket, basket_len) ||
        !confirmed || !pending || confirmed == pending) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || basket_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    const field fields[] = {{state, state_len}, {basket, basket_len}};
    uint8_t out[16];
    size_t out_len = 0;
    bendbsv_status status = execute_raw(t, OP_WALLET_BALANCE_BREAKDOWN, fields, 2, sizeof out, out, sizeof out, &out_len);
    if (status == BENDBSV_OK) {
        *confirmed = read_le64(out);
        *pending = read_le64(out + 8);
    }
    return status;
}

static int valid_spv_opts(const bendbsv_spv_options *o) {
    return o && o->mode <= BENDBSV_ATOMIC_BEEF && o->script_flags <= 63 &&
           o->has_anchor <= 1 && o->has_finality <= 1 &&
           (o->headers || o->header_count == 0);
}

static bendbsv_status impl_wallet_create_action(exec_target t,
                                                const uint8_t *state_wst1, size_t state_len,
                                                const uint8_t *ref, size_t ref_len,
                                                const uint8_t *draft_tx, size_t draft_tx_len,
                                                const uint8_t *create_payload, size_t payload_len,
                                                const uint8_t *input_beef, size_t input_beef_len,
                                                const bendbsv_spv_options *o,
                                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state_wst1, state_len) ||
        !valid_buf(ref, ref_len) || !valid_buf(draft_tx, draft_tx_len) ||
        !valid_buf(create_payload, payload_len) || !valid_buf(input_beef, input_beef_len) ||
        !valid_spv_opts(o) || (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (o->header_count > BENDBSV_MAX_HEADERS || o->script_work > BENDBSV_MAX_SCRIPT_WORK ||
        state_len > BENDBSV_MAX_REPLY_BYTES || draft_tx_len > BENDBSV_MAX_RAW_BYTES ||
        input_beef_len > BENDBSV_MAX_RECEIPT_BYTES) return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[6] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    uint8_t hf[5][8];
    le(hf[0], 8, o->base_height);
    le(hf[1], 8, o->anchor_height);
    le(hf[2], 8, o->minimum_fee);
    le(hf[3], 8, o->finality_height);
    le(hf[4], 8, o->finality_mtp);
    field fields[WALLET_CREATE_FIELDS + BENDBSV_MAX_HEADERS] = {
        {state_wst1, state_len}, {ref, ref_len}, {draft_tx, draft_tx_len},
        {create_payload, payload_len}, {input_beef, input_beef_len},
        {meta, 6}, {hf[0], 8}, {hf[1], 8}, {o->anchor_id, 32},
        {hf[2], 8}, {hf[3], 8}, {hf[4], 8}
    };
    for (size_t i = 0; i < o->header_count; ++i)
        fields[WALLET_CREATE_FIELDS + i] = (field){o->headers[i], 80};
    return execute_raw(t, OP_WALLET_CREATE, fields,
                       WALLET_CREATE_FIELDS + o->header_count, (size_t)-1,
                       out, out_cap, out_len);
}

static bendbsv_status impl_wallet_sign_action(exec_target t,
                                              const uint8_t *state_wst1, size_t state_len,
                                              const uint8_t *ref, size_t ref_len,
                                              const uint8_t *sign_payload, size_t payload_len,
                                              const bendbsv_spv_options *o,
                                              uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state_wst1, state_len) ||
        !valid_buf(ref, ref_len) || !valid_buf(sign_payload, payload_len) ||
        !valid_spv_opts(o) || (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (o->script_work > BENDBSV_MAX_SCRIPT_WORK || state_len > BENDBSV_MAX_REPLY_BYTES)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[6] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    uint8_t hf[3][8];
    le(hf[0], 8, o->minimum_fee);
    le(hf[1], 8, o->finality_height);
    le(hf[2], 8, o->finality_mtp);
    field fields[7] = {
        {state_wst1, state_len}, {ref, ref_len}, {sign_payload, payload_len},
        {meta, 6}, {hf[0], 8}, {hf[1], 8}, {hf[2], 8}
    };
    return execute_raw(t, OP_WALLET_SIGN, fields, 7, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_abort_action(exec_target t,
                                               const uint8_t *state_wst1, size_t state_len,
                                               const uint8_t *ref, size_t ref_len,
                                               uint8_t *next_state_out, size_t out_cap,
                                               size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state_wst1, state_len) ||
        !valid_buf(ref, ref_len) || (!next_state_out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || ref_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{state_wst1, state_len}, {ref, ref_len}};
    return execute_raw(t, OP_WALLET_ABORT, fields, 2, (size_t)-1,
                       next_state_out, out_cap, out_len);
}

static bendbsv_status impl_wallet_relinquish_output(exec_target t,
                                                     const uint8_t *state, size_t state_len,
                                                     const uint8_t *basket, size_t basket_len,
                                                     const uint8_t outpoint[36],
                                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(basket, basket_len) ||
        !outpoint || (!out && out_cap > 0) || basket_len < 5 || basket_len > 300)
        return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[3] = {{state, state_len}, {basket, basket_len}, {outpoint, 36}};
    return execute_raw(t, OP_WALLET_RELINQUISH_OUTPUT, fields, 3, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_certificate(const char *worker, uint8_t operation,
                                          const bendbsv_certificate_field *input, size_t count,
                                          uint8_t *out, size_t out_cap, size_t *out_len) {
    static const size_t counts[] = {1, 8, 5, 8, 14, 7};
    const exec_target t = {NULL, worker};
    if (!valid_target(t) || !input || (!out && out_cap) ||
        operation >= sizeof(counts) / sizeof(counts[0]) || count != counts[operation])
        return BENDBSV_BAD_ARGUMENT;
    field fields[15] = {{&operation, 1}};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(input[i].data, input[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, OP_WALLET_CERTIFICATE, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_brc103(exec_target t, uint8_t operation,
                                  const bendbsv_auth_field *input, size_t count,
                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    static const size_t counts[] = {6, 9, 9, 6, 9, 6, 9, 6, 9, 3};
    if (!valid_target(t) || !input || (!out && out_cap) ||
        operation >= sizeof(counts) / sizeof(counts[0]) || count != counts[operation])
        return BENDBSV_BAD_ARGUMENT;
    field fields[10] = {{&operation, 1}};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(input[i].data, input[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, OP_BRC103, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_brc103(const char *worker, uint8_t operation,
                              const bendbsv_auth_field *input, size_t count,
                              uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_brc103(t, operation, input, count, out, out_cap, out_len);
}

static bendbsv_status impl_brc104(exec_target t, uint8_t operation,
                                  const bendbsv_auth_field *input, size_t count,
                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    static const size_t counts[] = {13, 16, 10, 14};
    if (!valid_target(t) || !input || (!out && out_cap) ||
        operation >= sizeof(counts) / sizeof(counts[0]) || count != counts[operation])
        return BENDBSV_BAD_ARGUMENT;
    field fields[17] = {{&operation, 1}};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(input[i].data, input[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, OP_BRC104, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_brc104(const char *worker, uint8_t operation,
                              const bendbsv_auth_field *input, size_t count,
                              uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_brc104(t, operation, input, count, out, out_cap, out_len);
}

static bendbsv_status impl_brc116(exec_target t, uint8_t operation,
                                  const bendbsv_auth_field *input, size_t count,
                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !input || (!out && out_cap) || operation != 0 || count != 7)
        return BENDBSV_BAD_ARGUMENT;
    field fields[8] = {{&operation, 1}};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(input[i].data, input[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, OP_BRC116, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_brc116(const char *worker, uint8_t operation,
                              const bendbsv_auth_field *input, size_t count,
                              uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_brc116(t, operation, input, count, out, out_cap, out_len);
}

static bendbsv_status impl_spine_e_op(exec_target t, uint8_t op, uint8_t operation,
                                      const bendbsv_auth_field *input, size_t count,
                                      size_t max_fields,
                                      uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || (!input && count) || (!out && out_cap)
        || count == 0 || count + 1 > max_fields || count + 1 > MAX_FIELDS)
        return BENDBSV_BAD_ARGUMENT;
    field fields[MAX_FIELDS];
    fields[0] = (field){&operation, 1};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_buf(input[i].data, input[i].len)) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_RECEIPT_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, op, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_vault154(const char *worker, uint8_t operation,
                                const bendbsv_auth_field *input, size_t count,
                                uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_spine_e_op(t, OP_VAULT154, operation, input, count, 130, out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_data(const char *worker, uint8_t operation,
                                   const bendbsv_auth_field *input, size_t count,
                                   uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_spine_e_op(t, OP_WALLET_DATA, operation, input, count, 33, out, out_cap, out_len);
}

bendbsv_status bendbsv_gasp76(const char *worker, uint8_t operation,
                              const bendbsv_auth_field *input, size_t count,
                              uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_spine_e_op(t, OP_GASP76, operation, input, count, 13 + BENDBSV_MAX_HEADERS, out, out_cap, out_len);
}

static bendbsv_status impl_brc69_linkage(exec_target t, const uint8_t *meta, size_t meta_len,
                                         const bendbsv_auth_field *input, size_t count,
                                         uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !meta || meta_len < 1 || meta_len > 2 || !input || (!out && out_cap))
        return BENDBSV_BAD_ARGUMENT;
    uint8_t sub = meta[0];
    size_t want = sub == 0 ? 7 : sub == 1 ? 8 : sub == 2 ? 7 : sub == 3 ? 7 : sub == 4 ? 2
                : sub == 5 ? 5 : sub == 6 ? 6 : sub == 7 ? 6 : sub == 8 ? 7
                : sub == 9 ? 4 : sub == 10 ? 2 : sub == 11 ? 3 : sub == 12 ? 4
                : sub == 13 ? 1 : sub == 14 ? 1 : 0;
    size_t want_meta = (sub == 0 || sub == 1 || sub == 7 || sub == 8) ? 2 : 1;
    if (!want || count != want || meta_len != want_meta) return BENDBSV_BAD_ARGUMENT;
    field fields[9] = {{meta, meta_len}};
    for (size_t i = 0; i < count; ++i) {
        if (!input[i].data && input[i].len) return BENDBSV_BAD_ARGUMENT;
        if (input[i].len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        fields[i + 1] = (field){input[i].data, input[i].len};
    }
    return execute_raw(t, OP_BRC69_LINKAGE, fields, count + 1, (size_t)-1, out, out_cap, out_len);
}

bendbsv_status bendbsv_brc69_linkage(const char *worker, const uint8_t *meta, size_t meta_len,
                                     const bendbsv_auth_field *input, size_t count,
                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    const exec_target t = {NULL, worker};
    return impl_brc69_linkage(t, meta, meta_len, input, count, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_internalize_action(exec_target t,
                                                     const uint8_t *state_wst1, size_t state_len,
                                                     const uint8_t *atomic_beef, size_t atomic_len,
                                                     const uint8_t wallet_priv[32],
                                                     const uint8_t *specs_payload, size_t specs_len,
                                                     const bendbsv_spv_options *o,
                                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state_wst1, state_len) ||
        !valid_buf(atomic_beef, atomic_len) || !wallet_priv ||
        !valid_buf(specs_payload, specs_len) || !valid_spv_opts(o) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (o->header_count > BENDBSV_MAX_HEADERS || o->script_work > BENDBSV_MAX_SCRIPT_WORK ||
        state_len > BENDBSV_MAX_REPLY_BYTES || atomic_len > BENDBSV_MAX_RECEIPT_BYTES)
        return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[6] = {o->mode, o->has_anchor, o->has_finality, o->script_flags};
    le(meta + 4, 2, o->script_work);
    uint8_t hf[5][8];
    le(hf[0], 8, o->base_height);
    le(hf[1], 8, o->anchor_height);
    le(hf[2], 8, o->minimum_fee);
    le(hf[3], 8, o->finality_height);
    le(hf[4], 8, o->finality_mtp);
    field fields[WALLET_INTERNALIZE_FIELDS + BENDBSV_MAX_HEADERS] = {
        {state_wst1, state_len}, {atomic_beef, atomic_len}, {wallet_priv, 32},
        {specs_payload, specs_len}, {meta, 6}, {hf[0], 8}, {hf[1], 8},
        {o->anchor_id, 32}, {hf[2], 8}, {hf[3], 8}, {hf[4], 8}
    };
    for (size_t i = 0; i < o->header_count; ++i)
        fields[WALLET_INTERNALIZE_FIELDS + i] = (field){o->headers[i], 80};
    return execute_raw(t, OP_WALLET_INTERNALIZE, fields,
                       WALLET_INTERNALIZE_FIELDS + o->header_count, (size_t)-1,
                       out, out_cap, out_len);
}

static bendbsv_status impl_wallet_package(exec_target t, uint8_t op, const uint8_t *page, size_t plen,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *len) {
    if (!valid_target(t) || !page || plen < 2 || !beef || !blen || !valid_spv_opts(o) ||
        !valid_buf(out, cap) || !len) return BENDBSV_BAD_ARGUMENT;
    if (plen > BENDBSV_MAX_REPLY_BYTES || blen > BENDBSV_MAX_RECEIPT_BYTES ||
        o->header_count > BENDBSV_MAX_HEADERS) return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode[2] = {0, o->has_anchor}, base[8], height[8];
    le(base, 8, o->base_height);
    le(height, 8, o->anchor_height);
    field fields[6 + BENDBSV_MAX_HEADERS] = {
        {page, plen}, {beef, blen}, {mode, 2}, {base, 8}, {height, 8}, {o->anchor_id, 32}
    };
    for (size_t i = 0; i < o->header_count; ++i) fields[6+i] = (field){o->headers[i], 80};
    return execute_raw(t, op, fields, 6 + o->header_count, (size_t)-1, out, cap, len);
}

static bendbsv_status impl_wallet_query(exec_target t, uint8_t op,
                                               const uint8_t *query_payload, size_t query_len,
                                               uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(query_payload, query_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (query_len > (op == OP_WALLET_ATOMIC_SUBJECT ? BENDBSV_MAX_RECEIPT_BYTES : BENDBSV_MAX_REPLY_BYTES)) return BENDBSV_RESOURCE_LIMIT;
    field fields[1] = {{query_payload, query_len}};
    return execute_raw(t, op, fields, 1, (size_t)-1,
                       out, out_cap, out_len);
}

/* BRC-155 receive transitions (OP_WALLET_RECEIVE_*): pure ReceiptState
 * transitions over host-supplied blobs. The host persists the candidate
 * (with wallet state + index metadata) atomically, then adopts it. */
static bendbsv_status impl_wallet_receive_discover(exec_target t,
                                                   const uint8_t *state, size_t state_len,
                                                   uint64_t index,
                                                   const uint8_t *outpoint, size_t outpoint_len,
                                                   uint8_t ingestion,
                                                   uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        !valid_buf(outpoint, outpoint_len) || ingestion > 2 ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || outpoint_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t idx[8];
    le(idx, 8, index);
    field fields[4] = {{state, state_len}, {idx, 8}, {outpoint, outpoint_len}, {&ingestion, 1}};
    return execute_raw(t, OP_WALLET_RECEIVE_DISCOVER, fields, 4, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_adopt(exec_target t,
                                                const uint8_t *candidate, size_t candidate_len,
                                                const uint8_t *live, size_t live_len,
                                                int saved,
                                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(candidate, candidate_len) ||
        !valid_buf(live, live_len) || (saved != 0 && saved != 1) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (candidate_len > BENDBSV_MAX_REPLY_BYTES || live_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t flag = (uint8_t)saved;
    field fields[3] = {{candidate, candidate_len}, {live, live_len}, {&flag, 1}};
    return execute_raw(t, OP_WALLET_RECEIVE_ADOPT, fields, 3, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_allocate(exec_target t,
                                                   const uint8_t *state, size_t state_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[1] = {{state, state_len}};
    return execute_raw(t, OP_WALLET_RECEIVE_ALLOCATE, fields, 1, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_unsee(exec_target t,
                                                const uint8_t *state, size_t state_len,
                                                uint64_t index,
                                                const uint8_t *outpoint, size_t outpoint_len,
                                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        !valid_buf(outpoint, outpoint_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || outpoint_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t idx[8];
    le(idx, 8, index);
    field fields[3] = {{state, state_len}, {idx, 8}, {outpoint, outpoint_len}};
    return execute_raw(t, OP_WALLET_RECEIVE_UNSEE, fields, 3, (size_t)-1, out, out_cap, out_len);
}

/* Sweep 10 T15-T16 delivery/receipt extensions (61-65): pure Bend decisions
 * over DSV1/EVT1/RCV1 blobs. Host marshals and persists only; no protocol
 * rules in C. Replies mirror JS: decide=[tag(,reason)], finish/prune/deep=
 * enc_blob(state), recover=[0] refused or [1] enc_blob(state). */
static bendbsv_status impl_wallet_receive_decide(exec_target t,
                                                 const uint8_t *state, size_t state_len,
                                                 const uint8_t *event, size_t event_len,
                                                 uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(event, event_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || event_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{state, state_len}, {event, event_len}};
    return execute_raw(t, OP_WALLET_RECEIVE_DECIDE, fields, 2, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_finish(exec_target t,
                                                 const uint8_t *state, size_t state_len,
                                                 const uint8_t *event, size_t event_len,
                                                 uint8_t ingestion,
                                                 uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(event, event_len) ||
        ingestion > 2 || (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || event_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[3] = {{state, state_len}, {event, event_len}, {&ingestion, 1}};
    return execute_raw(t, OP_WALLET_RECEIVE_FINISH, fields, 3, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_prune(exec_target t,
                                                const uint8_t *state, size_t state_len,
                                                const uint8_t *stale, size_t stale_len,
                                                const uint8_t *funded, size_t funded_len,
                                                uint8_t ingestion,
                                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) || !valid_buf(stale, stale_len) ||
        !valid_buf(funded, funded_len) || ingestion > 2 ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || stale_len > BENDBSV_MAX_REPLY_BYTES ||
        funded_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[4] = {{state, state_len}, {stale, stale_len}, {funded, funded_len}, {&ingestion, 1}};
    return execute_raw(t, OP_WALLET_RECEIVE_PRUNE, fields, 4, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_deep_resurrect(exec_target t,
                                                         const uint8_t *state, size_t state_len,
                                                         uint64_t index,
                                                         int funded,
                                                         uint8_t ingestion,
                                                         uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        (funded != 0 && funded != 1) || ingestion > 2 ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t f = (uint8_t)funded;
    uint8_t idx[8];
    le(idx, 8, index);
    field fields[4] = {{state, state_len}, {idx, 8}, {&f, 1}, {&ingestion, 1}};
    return execute_raw(t, OP_WALLET_RECEIVE_DEEP_RESURRECT, fields, 4, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_recover(exec_target t,
                                                  const uint8_t *state, size_t state_len,
                                                  int force,
                                                  uint64_t counter,
                                                  uint32_t count,
                                                  uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        (force != 0 && force != 1) || (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t f = (uint8_t)force;
    uint8_t ctr[8];
    le(ctr, 8, counter);
    uint8_t n[4];
    le(n, 4, count);
    field fields[4] = {{state, state_len}, {&f, 1}, {ctr, 8}, {n, 4}};
    return execute_raw(t, OP_WALLET_RECEIVE_RECOVER, fields, 4, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_receive_gap(exec_target t,
                                              const uint8_t *state, size_t state_len,
                                              int force,
                                              const uint8_t *progress, size_t progress_len,
                                              uint32_t gap_limit,
                                              const uint8_t *observations, size_t observations_len,
                                              uint64_t frontier,
                                              uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || !valid_buf(state, state_len) ||
        (force != 0 && force != 1) || !valid_buf(progress, progress_len) ||
        !valid_buf(observations, observations_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || progress_len > BENDBSV_MAX_REPLY_BYTES ||
        observations_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t f = (uint8_t)force;
    uint8_t limit[4];
    le(limit, 4, gap_limit);
    uint8_t fr[8];
    le(fr, 8, frontier);
    field fields[6] = {{state, state_len}, {&f, 1}, {progress, progress_len},
                       {limit, 4}, {observations, observations_len}, {fr, 8}};
    return execute_raw(t, OP_WALLET_RECEIVE_GAP, fields, 6, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_wallet_wire100_request(exec_target t,
                                                  const uint8_t *frame, size_t frame_len,
                                                  uint8_t *call_code_out,
                                                  char *originator_out, size_t originator_cap,
                                                  size_t *originator_len,
                                                  uint8_t *canonical_out, size_t canonical_cap,
                                                  size_t *canonical_len) {
    if (!valid_target(t) || !valid_buf(frame, frame_len) ||
        (!originator_out && originator_cap > 0) || (!canonical_out && canonical_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (frame_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t *reply = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    uint8_t cmd = 0;
    field fields[2] = {{&cmd, 1}, {frame, frame_len}};
    size_t rlen = 0;
    bendbsv_status st = execute_raw(t, OP_WALLET_WIRE100, fields, 2, (size_t)-1,
                                    reply, BENDBSV_MAX_REPLY_BYTES, &rlen);
    if (st == BENDBSV_OK) {
        if (rlen < 2) {
            st = BENDBSV_WORKER_PROTOCOL;
        } else {
            uint8_t code = reply[0];
            size_t olen = reply[1];
            if (code < 1 || code > 28 || olen > 250 || rlen < 2 + olen) {
                st = BENDBSV_WORKER_PROTOCOL;
            } else {
                size_t clen = rlen - (2 + olen);
                if (originator_len) *originator_len = olen;
                if (canonical_len) *canonical_len = clen;
                if ((originator_out && originator_cap <= olen) ||
                    (canonical_out && canonical_cap < clen)) {
                    st = BENDBSV_BUFFER_TOO_SMALL;
                } else {
                    if (call_code_out) *call_code_out = code;
                    if (originator_out) {
                        if (olen > 0) memcpy(originator_out, reply + 2, olen);
                        originator_out[olen] = '\0';
                    }
                    if (canonical_out && clen > 0) {
                        memcpy(canonical_out, reply + 2 + olen, clen);
                    }
                }
            }
        }
    }
    free(reply);
    return st;
}

static bendbsv_status impl_wallet_wire100_response(exec_target t,
                                                   uint8_t call_code, uint8_t flags,
                                                   const uint8_t *frame, size_t frame_len,
                                                   uint8_t *error_code_out,
                                                   uint8_t *canonical_out, size_t canonical_cap,
                                                   size_t *canonical_len) {
    if (!valid_target(t) || flags > 3 || !valid_buf(frame, frame_len) ||
        (!canonical_out && canonical_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (frame_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t *reply = (uint8_t *)malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!reply) return BENDBSV_WORKER_START_FAILED;
    uint8_t cmd[3] = {1, call_code, flags};
    field fields[2] = {{cmd, 3}, {frame, frame_len}};
    size_t rlen = 0;
    bendbsv_status st = execute_raw(t, OP_WALLET_WIRE100, fields, 2, (size_t)-1,
                                    reply, BENDBSV_MAX_REPLY_BYTES, &rlen);
    if (st == BENDBSV_OK) {
        if (rlen < 1) {
            st = BENDBSV_WORKER_PROTOCOL;
        } else {
            size_t clen = rlen - 1;
            if (canonical_len) *canonical_len = clen;
            if (canonical_out && canonical_cap < clen) {
                st = BENDBSV_BUFFER_TOO_SMALL;
            } else {
                if (error_code_out) *error_code_out = reply[0];
                if (canonical_out && clen > 0) memcpy(canonical_out, reply + 1, clen);
            }
        }
    }
    free(reply);
    return st;
}

/* --- Public One-Shot Entrypoints (36 symbols) --- */

static exec_target oneshot(const char *w) { return (exec_target){NULL, w}; }
static exec_target sess_t(bendbsv_session *s) { return (exec_target){s, NULL}; }

bendbsv_status bendbsv_inspect_raw_tx(const char *w, const uint8_t *raw, size_t raw_len, bendbsv_result *r)
{ return impl_inspect_raw_tx(oneshot(w), raw, raw_len, r); }
bendbsv_status bendbsv_verify_receipt(const char *w, const uint8_t *rcpt, size_t len, const bendbsv_receipt_options *o, bendbsv_result *r)
{ return impl_verify_receipt(oneshot(w), rcpt, len, o, r); }
bendbsv_status bendbsv_verify_payment(const char *w, const uint8_t *rcpt, size_t len, const bendbsv_receipt_options *o, const bendbsv_recipient *exp, size_t exp_n, bendbsv_result *r)
{ return impl_verify_payment(oneshot(w), rcpt, len, o, exp, exp_n, r); }
bendbsv_status bendbsv_brc36_encode(const char *w, uint8_t fmt, const bendbsv_brc36_record *rec, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc36_encode(oneshot(w), fmt, rec, out, cap, olen); }
bendbsv_status bendbsv_brc36_decode(const char *w, uint8_t fmt, const uint8_t *p, size_t plen, bendbsv_brc36_decoded *meta, uint8_t *sc, size_t scap, uint8_t *tx, size_t tcap)
{ return impl_brc36_decode(oneshot(w), fmt, p, plen, meta, sc, scap, tx, tcap); }
bendbsv_status bendbsv_brc36_verify(const char *w, uint8_t fmt, const uint8_t *p, size_t plen, const bendbsv_spv_options *o, bendbsv_verified_outpoint *out, uint8_t *sc, size_t scap)
{ return impl_brc36_verify(oneshot(w), fmt, p, plen, o, out, sc, scap); }
bendbsv_status bendbsv_tsc_verify(const char *w, const uint8_t *proof, size_t len, const bendbsv_tsc_verify_options *o, bendbsv_tsc_verified *out)
{ return impl_tsc_verify(oneshot(w), proof, len, o, out); }
bendbsv_status bendbsv_verify_spv(const char *w, const uint8_t *pkg, size_t len, const bendbsv_spv_options *o, bendbsv_result *r)
{ return impl_verify_spv(oneshot(w), pkg, len, o, r); }
bendbsv_status bendbsv_verify_spv_with_known(const char *w, const uint8_t *pkg, size_t len, const bendbsv_spv_options *o, const bendbsv_known_parent *kp, size_t klen, bendbsv_known_spv_result *r)
{ return impl_verify_spv_with_known(oneshot(w), pkg, len, o, kp, klen, r); }
bendbsv_status bendbsv_verify_spv_at_heights(const char *w, const uint8_t *pkg, size_t len,
    const bendbsv_sparse_spv_options *o, bendbsv_result *r)
{ return impl_verify_spv_at_heights(oneshot(w), pkg, len, o, r); }
bendbsv_status bendbsv_beef_required_heights(const char *w, const uint8_t *pkg, size_t len,
    uint64_t *heights, size_t capacity, size_t *height_count)
{ return impl_beef_required_heights(oneshot(w), pkg, len, heights, capacity, height_count); }
bendbsv_status bendbsv_beef_merge(const char *w, const uint8_t *left, size_t left_len,
    const uint8_t *right, size_t right_len, uint8_t *out, size_t capacity, size_t *out_len)
{ return impl_beef_merge(oneshot(w), left, left_len, right, right_len, out, capacity, out_len); }
bendbsv_status bendbsv_atomic_beef_decode(const char *w, const uint8_t *pkg, size_t len,
    uint8_t subject[32], uint8_t *beef, size_t capacity, size_t *beef_len)
{ return impl_atomic_beef_decode(oneshot(w), pkg, len, subject, beef, capacity, beef_len); }
bendbsv_status bendbsv_atomic_beef_encode(const char *w, const uint8_t subject[32],
    const uint8_t *beef, size_t len, uint8_t *out, size_t capacity, size_t *out_len)
{ return impl_atomic_beef_encode(oneshot(w), subject, beef, len, out, capacity, out_len); }
bendbsv_status bendbsv_header_chain_verify_batch(const char *w, const bendbsv_chain_tip *tip, const uint8_t (*headers)[80], size_t header_count, bendbsv_header_batch_result *r)
{ return impl_header_chain_verify_batch(oneshot(w), tip, headers, header_count, r); }
bendbsv_status bendbsv_header_chain_verify_mainnet_batch(const char *w,
    const bendbsv_mainnet_state *prior, const uint8_t (*headers)[80],
    size_t count, bendbsv_chain_tip *tip, bendbsv_mainnet_state *next)
{ return impl_header_chain_verify_mainnet_batch(oneshot(w), prior, headers, count, tip, next); }

bendbsv_status bendbsv_header_chain_compare_fork(const char *w, const bendbsv_chain_tip *anc, const uint8_t (*cur)[80], size_t cur_n, const uint8_t (*cand)[80], size_t cand_n, bendbsv_fork_decision *r)
{ return impl_header_chain_compare_fork(oneshot(w), anc, cur, cur_n, cand, cand_n, r); }
bendbsv_status bendbsv_hash(const char *w, uint8_t alg, const uint8_t *d, size_t n, uint8_t *out, size_t cap, size_t *olen)
{ return impl_hash(oneshot(w), alg, d, n, out, cap, olen); }
bendbsv_status bendbsv_public_key_from_private(const char *w, const uint8_t priv[32], uint8_t pub[33])
{ return impl_public_key_from_private(oneshot(w), priv, pub); }
bendbsv_status bendbsv_ecdsa_sign(const char *w, const uint8_t dig[32], const uint8_t priv[32], uint8_t low_s, uint8_t *out, size_t cap, size_t *olen)
{ return impl_ecdsa_sign(oneshot(w), dig, priv, low_s, out, cap, olen); }
bendbsv_status bendbsv_ecdsa_verify(const char *w, const uint8_t dig[32], const uint8_t *sig, size_t slen, const uint8_t *pub, size_t plen, uint8_t low_s)
{ return impl_ecdsa_verify(oneshot(w), dig, sig, slen, pub, plen, low_s); }
bendbsv_status bendbsv_brc42_recipient_public(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33])
{ return impl_brc42(oneshot(w), 2, priv, pub, plen, inv, ilen, NULL, out, 33, NULL); }
bendbsv_status bendbsv_brc42_sign_digest(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, const uint8_t digest[32], uint8_t *der_out, size_t der_cap, size_t *der_len)
{ return impl_brc42(oneshot(w), 3, priv, pub, plen, inv, ilen, digest, der_out, der_cap, der_len); }
bendbsv_status bendbsv_brc42_derive_private(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[32])
{ return impl_brc42(oneshot(w), 0, priv, pub, plen, inv, ilen, NULL, out, 32, NULL); }
bendbsv_status bendbsv_brc42_derive_public(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33])
{ return impl_brc42(oneshot(w), 1, priv, pub, plen, inv, ilen, NULL, out, 33, NULL); }
bendbsv_status bendbsv_hmac_sha256(const char *w, const uint8_t *k, size_t klen, const uint8_t *d, size_t dlen, uint8_t mac[32])
{ return impl_hmac_sha256(oneshot(w), k, klen, d, dlen, mac); }
bendbsv_status bendbsv_aes_gcm_encrypt(const char *w, const uint8_t *k, size_t klen, const uint8_t *iv, size_t ivlen, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t tag[16], uint8_t *ct, size_t ctcap)
{ return impl_aes_gcm_encrypt(oneshot(w), k, klen, iv, ivlen, aad, aadlen, pt, ptlen, tag, ct, ctcap); }
bendbsv_status bendbsv_aes_gcm_decrypt(const char *w, const uint8_t *k, size_t klen, const uint8_t *iv, size_t ivlen, const uint8_t *aad, size_t aadlen, const uint8_t tag[16], const uint8_t *ct, size_t ctlen, uint8_t *pt, size_t ptcap)
{ return impl_aes_gcm_decrypt(oneshot(w), k, klen, iv, ivlen, aad, aadlen, tag, ct, ctlen, pt, ptcap); }
bendbsv_status bendbsv_hd_master(const char *w, const uint8_t *seed, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_hd_master(oneshot(w), seed, slen, out, cap, olen); }
bendbsv_status bendbsv_hd_derive_child(const char *w, const char *kb58, uint32_t idx, char *out, size_t cap, size_t *olen)
{ return impl_hd_derive_child(oneshot(w), kb58, idx, out, cap, olen); }
bendbsv_status bendbsv_hd_neuter(const char *w, const char *xprv, char *out, size_t cap, size_t *olen)
{ return impl_hd_neuter(oneshot(w), xprv, out, cap, olen); }
bendbsv_status bendbsv_mnemonic_from_entropy(const char *w, const uint8_t *ent, size_t elen, char *out, size_t cap, size_t *olen)
{ return impl_mnemonic_from_entropy(oneshot(w), ent, elen, out, cap, olen); }
bendbsv_status bendbsv_seed_from_mnemonic(const char *w, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[64])
{ return impl_seed_from_mnemonic(oneshot(w), 4, m, pp, pplen, out); }
bendbsv_status bendbsv_brc157_seed_from_mnemonic(const char *w, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[64])
{ return impl_seed_from_mnemonic(oneshot(w), 6, m, pp, pplen, out); }
bendbsv_status bendbsv_brc75_key_from_mnemonic(const char *w, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[32])
{ return impl_brc75_key_from_mnemonic(oneshot(w), m, pp, pplen, out); }
bendbsv_status bendbsv_split_recovery_shares(const char *w, const uint8_t *key, size_t klen, uint32_t n, uint32_t m, const uint8_t *seed, size_t slen, const uint8_t *tape, size_t tlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_split_recovery_shares(oneshot(w), key, klen, n, m, seed, slen, tape, tlen, out, cap, olen); }
bendbsv_status bendbsv_reconstruct_recovery_shares(const char *w, const bendbsv_recovery_share *shares, size_t count, uint8_t key_out[32])
{ return impl_reconstruct_recovery_shares(oneshot(w), (const share_field *)shares, count, key_out); }
bendbsv_status bendbsv_recover_entropy(const char *w, const char *tag, const uint8_t *key, size_t klen, int width, uint8_t *out, size_t cap, size_t *olen)
{ return impl_recover_entropy_mnemonic(oneshot(w), 9, tag, key, klen, width, out, cap, olen); }
bendbsv_status bendbsv_recover_mnemonic(const char *w, const char *tag, const uint8_t *key, size_t klen, int width, char *out, size_t cap, size_t *olen)
{ return impl_recover_mnemonic_cstr(oneshot(w), tag, key, klen, width, out, cap, olen); }
bendbsv_status bendbsv_seed_from_recovery_shares(const char *w, const bendbsv_recovery_share *shares, size_t count, int width, const uint8_t *pp, size_t pplen, uint8_t seed_out[64])
{ return impl_seed_from_recovery_shares(oneshot(w), (const share_field *)shares, count, width, pp, pplen, seed_out); }
bendbsv_status bendbsv_p2pkh_lock_script(const char *w, const uint8_t h160[20], uint8_t out[25])
{ return impl_p2pkh_lock_script(oneshot(w), h160, out); }
bendbsv_status bendbsv_p2pkh_unlock_script(const char *w, const uint8_t *sig, size_t slen, uint8_t st, const uint8_t *pub, size_t plen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_p2pkh_unlock_script(oneshot(w), sig, slen, st, pub, plen, out, cap, olen); }
bendbsv_status bendbsv_p2pkh_address_encode(const char *w, uint8_t net, const uint8_t h160[20], char *out, size_t cap, size_t *olen)
{ return impl_p2pkh_address_encode(oneshot(w), net, h160, out, cap, olen); }
bendbsv_status bendbsv_p2pkh_address_decode(const char *w, const char *addr, size_t alen, int net, uint8_t hash_out[20], uint8_t script_out[25], uint8_t *detected_out)
{ return impl_p2pkh_address_decode(oneshot(w), addr, alen, net, hash_out, script_out, detected_out); }
bendbsv_status bendbsv_p2pkh_locking_script_to_address(const char *w, uint8_t net, const uint8_t *sc, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_p2pkh_locking_script_to_address(oneshot(w), net, sc, slen, out, cap, olen); }
bendbsv_status bendbsv_tx_frame_decode_exact(const char *w, const uint8_t *fr, size_t flen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(oneshot(w), 0, fr, flen, out, cap, olen); }
bendbsv_status bendbsv_tx_frame_decode_stream(const char *w, const uint8_t *fr, size_t flen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(oneshot(w), 1, fr, flen, out, cap, olen); }
bendbsv_status bendbsv_tx_frame_encode_raw(const char *w, const uint8_t *raw, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(oneshot(w), 2, raw, rlen, out, cap, olen); }
bendbsv_status bendbsv_bump_validate(const char *w, const uint8_t *b, size_t blen, uint64_t *bh, uint8_t *th, uint8_t root[32])
{ return impl_bump_validate(oneshot(w), b, blen, bh, th, root); }
bendbsv_status bendbsv_bump_combine(const char *w, const uint8_t *l, size_t llen, const uint8_t *r, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_combine(oneshot(w), l, llen, r, rlen, out, cap, olen); }
bendbsv_status bendbsv_bump_to_json(const char *w, const uint8_t *b, size_t blen, char *out, size_t cap, size_t *olen)
{ return impl_bump_to_json(oneshot(w), b, blen, out, cap, olen); }
bendbsv_status bendbsv_bump_from_json(const char *w, const char *j, size_t jlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_bytes(oneshot(w), 3, (const uint8_t *)j, jlen, out, cap, olen); }
bendbsv_status bendbsv_bump_trim(const char *w, const uint8_t *b, size_t blen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_bytes(oneshot(w), 4, b, blen, out, cap, olen); }
bendbsv_status bendbsv_asm_encode(const char *w, const uint8_t *sc, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_asm_encode(oneshot(w), sc, slen, out, cap, olen); }
bendbsv_status bendbsv_asm_decode(const char *w, const char *txt, uint8_t *out, size_t cap, size_t *olen)
{ return impl_asm_decode(oneshot(w), txt, out, cap, olen); }
bendbsv_status bendbsv_sighash_digest(const char *w, const uint8_t *raw, size_t rlen, uint32_t idx, uint64_t sat, const uint8_t *sub, size_t slen, uint32_t scope, uint8_t out[32])
{ return impl_sighash_digest(oneshot(w), raw, rlen, idx, sat, sub, slen, scope, out); }
bendbsv_status bendbsv_build_distribution(const char *worker, uint8_t mode,
    const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen)
{
    if (mode < BENDBSV_DISTRIBUTE_SWEEP || mode > BENDBSV_DISTRIBUTE_CONSOLIDATE)
        return BENDBSV_BAD_ARGUMENT;
    return impl_build_tx(oneshot(worker), mode, 0, req, meta, out, cap, olen);
}

bendbsv_status bendbsv_build_tx_with_required(const char *w, const bendbsv_build_tx_request *req,
    size_t required_count, bendbsv_build_tx_result *meta, uint8_t *out, size_t cap, size_t *olen)
{
    if (required_count == 0) return BENDBSV_BAD_ARGUMENT;
    return impl_build_tx(oneshot(w), 4, required_count, req, meta, out, cap, olen);
}

bendbsv_status bendbsv_beef_source_outputs(const char *w, const uint8_t *beef, size_t beef_len,
    const uint8_t *points, size_t count, uint8_t *out, size_t cap, size_t *olen)
{ return impl_beef_source_outputs(oneshot(w), beef, beef_len, points, count, out, cap, olen); }

bendbsv_status bendbsv_build_tx(const char *w, const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta, uint8_t *out, size_t cap, size_t *olen)
{ return impl_build_tx(oneshot(w), 0, 0, req, meta, out, cap, olen); }
bendbsv_status bendbsv_brc43_derive_bytes(const char *w, uint8_t lvl, const char *proto, const char *kid, size_t klen, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t wp, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc43_derive(oneshot(w), lvl, proto, kid, klen, cpm, cppub, cplen, fs, wp, priv, out, cap, olen); }
bendbsv_status bendbsv_brc43_derive(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t wp, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc43_derive(oneshot(w), lvl, proto, kid, kid ? strlen(kid) : 0, cpm, cppub, cplen, fs, wp, priv, out, cap, olen); }
bendbsv_status bendbsv_brc3_create_signature(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t dh, const uint8_t *pl, size_t pllen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc3_create_signature(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, dh, pl, pllen, priv, out, cap, olen); }
bendbsv_status bendbsv_brc3_verify_signature(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t dh, const uint8_t *pl, size_t pllen, const uint8_t *sig, size_t slen, const uint8_t priv[32])
{ return impl_brc3_verify_signature(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, fs, dh, pl, pllen, sig, slen, priv); }
bendbsv_status bendbsv_brc2_encrypt(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *iv, size_t ivlen, const uint8_t *pt, size_t ptlen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc2_encrypt(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, iv, ivlen, pt, ptlen, priv, out, cap, olen); }
bendbsv_status bendbsv_brc2_decrypt(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *ct, size_t ctlen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc2_decrypt(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, ct, ctlen, priv, out, cap, olen); }
bendbsv_status bendbsv_brc2_create_hmac(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *d, size_t dlen, const uint8_t priv[32], uint8_t out[32])
{ return impl_brc2_create_hmac(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, d, dlen, priv, out); }
bendbsv_status bendbsv_brc2_verify_hmac(const char *w, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *d, size_t dlen, const uint8_t *mac, size_t mlen, const uint8_t priv[32])
{ return impl_brc2_verify_hmac(oneshot(w), lvl, proto, kid, cpm, cppub, cplen, d, dlen, mac, mlen, priv); }
bendbsv_status bendbsv_brc77_sign(const char *w, uint8_t desig, const uint8_t priv[32], const uint8_t *vpub, size_t vlen, const uint8_t kid[32], const uint8_t *msg, size_t mlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc77_sign(oneshot(w), desig, priv, vpub, vlen, kid, msg, mlen, out, cap, olen); }
bendbsv_status bendbsv_brc77_verify(const char *w, const uint8_t *env, size_t elen, const uint8_t *msg, size_t mlen, const uint8_t *rpriv, size_t rlen, uint8_t out[33])
{ return impl_brc77_verify(oneshot(w), env, elen, msg, mlen, rpriv, rlen, out); }
bendbsv_status bendbsv_brc78_encrypt(const char *w, const uint8_t spriv[32], const uint8_t rpub[33], const uint8_t kid[32], const uint8_t iv[32], const uint8_t *pt, size_t ptlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc78_encrypt(oneshot(w), spriv, rpub, kid, iv, pt, ptlen, out, cap, olen); }
bendbsv_status bendbsv_brc78_decrypt(const char *w, const uint8_t *env, size_t elen, const uint8_t rpriv[32], uint8_t spub[33], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc78_decrypt(oneshot(w), env, elen, rpriv, spub, out, cap, olen); }
bendbsv_status bendbsv_tx_input_outpoints(const char *w,
    const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_tx_input_outpoints(oneshot(w), raw, raw_len, out, out_cap, out_len); }

bendbsv_status bendbsv_wallet_color207(const char *worker, const bendbsv_color_field *fields,
    size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_color207(oneshot(worker), fields, count, out, cap, len); }

bendbsv_status bendbsv_wallet_nosend(const char *worker, uint8_t action,
    const bendbsv_nosend_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_nosend(oneshot(worker), action, fields, count, out, cap, len); }

bendbsv_status bendbsv_wallet_observe_mined(const char *w,
    const uint8_t *state, size_t state_len, const uint8_t *atomic, size_t atomic_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_observe_mined(oneshot(w), state, state_len, atomic, atomic_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_wallet_reconcile_chain(const char *w,
    const uint8_t *state, size_t state_len, uint64_t tip, const bendbsv_canonical_header *headers, size_t header_count,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_reconcile_chain(oneshot(w), state, state_len, tip, headers, header_count, out, out_cap, out_len); }

bendbsv_status bendbsv_wallet_balance_breakdown(const char *w,
    const uint8_t *state, size_t state_len, const uint8_t *basket, size_t basket_len, uint64_t *confirmed, uint64_t *pending)
{ return impl_wallet_balance_breakdown(oneshot(w), state, state_len, basket, basket_len, confirmed, pending); }

bendbsv_status bendbsv_wallet_create_action_at_heights(const char *w,
    const uint8_t *state, size_t state_len,
    const uint8_t *ref, size_t ref_len, const uint8_t *draft, size_t draft_len,
    const uint8_t *payload, size_t payload_len, const uint8_t *beef, size_t beef_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_create_action_at_heights(oneshot(w), state, state_len, ref, ref_len, draft, draft_len, payload, payload_len, beef, beef_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_wallet_internalize_action_at_heights(const char *w,
    const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t beef_len, const uint8_t priv[32], const uint8_t *specs, size_t specs_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_internalize_action_at_heights(oneshot(w), state, state_len, beef, beef_len, priv, specs, specs_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_wallet_create_action(const char *w, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, const uint8_t *dtx, size_t dlen, const uint8_t *cp, size_t clen, const uint8_t *beef, size_t blen, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_create_action(oneshot(w), st, slen, ref, rlen, dtx, dlen, cp, clen, beef, blen, o, out, cap, olen); }
bendbsv_status bendbsv_wallet_sign_action(const char *w, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, const uint8_t *sp, size_t splen, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_sign_action(oneshot(w), st, slen, ref, rlen, sp, splen, o, out, cap, olen); }
bendbsv_status bendbsv_wallet_abort_action(const char *w, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_abort_action(oneshot(w), st, slen, ref, rlen, out, cap, olen); }
bendbsv_status bendbsv_wallet_relinquish_output(const char *w, const uint8_t *st, size_t slen, const uint8_t *basket, size_t blen, const uint8_t outpoint[36], uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_relinquish_output(oneshot(w), st, slen, basket, blen, outpoint, out, cap, olen); }
bendbsv_status bendbsv_wallet_internalize_action(const char *w, const uint8_t *st, size_t slen, const uint8_t *abeef, size_t alen, const uint8_t priv[32], const uint8_t *specs, size_t spl, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_internalize_action(oneshot(w), st, slen, abeef, alen, priv, specs, spl, o, out, cap, olen); }
bendbsv_status bendbsv_wallet_page_beef(const char *worker, const uint8_t *page, size_t plen,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(oneshot(worker), OP_WALLET_PAGE_BEEF, page, plen, beef, blen, options, out, cap, len); }

/* Pass the exact post-create state. Result is u16 LE reference length, raw reference, then partial Atomic BEEF. */
bendbsv_status bendbsv_wallet_signable_transaction(const char *worker, const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(oneshot(worker), OP_WALLET_SIGNABLE, state, state_len, beef, blen, options, out, cap, len); }

/* Package a transaction with its parents. Verify the result before treating it as a signed payment. */
bendbsv_status bendbsv_wallet_action_beef(const char *worker, const uint8_t *raw_tx, size_t raw_tx_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(oneshot(worker), OP_WALLET_ACTION_BEEF, raw_tx, raw_tx_len, beef, blen, options, out, cap, len); }

bendbsv_status bendbsv_wallet_list_outputs(const char *w, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(oneshot(w), OP_WALLET_LIST_OUTPUTS, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_wallet_list_actions(const char *w, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(oneshot(w), OP_WALLET_LIST_ACTIONS, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_wallet_atomic_subject(const char *w, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(oneshot(w), OP_WALLET_ATOMIC_SUBJECT, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_wallet_receive_discover(const char *w, const uint8_t *state, size_t slen, uint64_t index, const uint8_t *outpoint, size_t olen_, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_discover(oneshot(w), state, slen, index, outpoint, olen_, ingestion, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_adopt(const char *w, const uint8_t *candidate, size_t clen, const uint8_t *live, size_t llen, int saved, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_adopt(oneshot(w), candidate, clen, live, llen, saved, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_allocate(const char *w, const uint8_t *state, size_t slen, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_allocate(oneshot(w), state, slen, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_unsee(const char *w, const uint8_t *state, size_t slen, uint64_t index, const uint8_t *outpoint, size_t olen_, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_unsee(oneshot(w), state, slen, index, outpoint, olen_, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_decide(const char *w, const uint8_t *state, size_t slen, const uint8_t *event, size_t elen, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_decide(oneshot(w), state, slen, event, elen, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_finish(const char *w, const uint8_t *state, size_t slen, const uint8_t *event, size_t elen, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_finish(oneshot(w), state, slen, event, elen, ingestion, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_prune(const char *w, const uint8_t *state, size_t slen, const uint8_t *stale, size_t stale_len, const uint8_t *funded, size_t funded_len, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_prune(oneshot(w), state, slen, stale, stale_len, funded, funded_len, ingestion, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_deep_resurrect(const char *w, const uint8_t *state, size_t slen, uint64_t index, int funded, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_deep_resurrect(oneshot(w), state, slen, index, funded, ingestion, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_recover(const char *w, const uint8_t *state, size_t slen, int force, uint64_t counter, uint32_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_recover(oneshot(w), state, slen, force, counter, count, out, cap, len); }
bendbsv_status bendbsv_wallet_receive_gap(const char *w, const uint8_t *state, size_t slen, int force, const uint8_t *progress, size_t plen, uint32_t gap_limit, const uint8_t *observations, size_t olen_, uint64_t frontier, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_gap(oneshot(w), state, slen, force, progress, plen, gap_limit, observations, olen_, frontier, out, cap, len); }
bendbsv_status bendbsv_wallet_wire100_request(const char *w, const uint8_t *frame, size_t flen, uint8_t *code, char *orig, size_t ocap, size_t *olen, uint8_t *canon, size_t ccap, size_t *clen)
{ return impl_wallet_wire100_request(oneshot(w), frame, flen, code, orig, ocap, olen, canon, ccap, clen); }
bendbsv_status bendbsv_wallet_wire100_response(const char *w, uint8_t code, uint8_t flags, const uint8_t *frame, size_t flen, uint8_t *err, uint8_t *canon, size_t ccap, size_t *clen)
{ return impl_wallet_wire100_response(oneshot(w), code, flags, frame, flen, err, canon, ccap, clen); }

/* --- Public Persistent-Session Entrypoints (36 symbols) --- */

bendbsv_status bendbsv_session_inspect_raw_tx(bendbsv_session *s, const uint8_t *raw, size_t raw_len, bendbsv_result *r)
{ return impl_inspect_raw_tx(sess_t(s), raw, raw_len, r); }
bendbsv_status bendbsv_session_verify_receipt(bendbsv_session *s, const uint8_t *rcpt, size_t len, const bendbsv_receipt_options *o, bendbsv_result *r)
{ return impl_verify_receipt(sess_t(s), rcpt, len, o, r); }
bendbsv_status bendbsv_session_verify_payment(bendbsv_session *s, const uint8_t *rcpt, size_t len, const bendbsv_receipt_options *o, const bendbsv_recipient *exp, size_t exp_n, bendbsv_result *r)
{ return impl_verify_payment(sess_t(s), rcpt, len, o, exp, exp_n, r); }
bendbsv_status bendbsv_session_brc36_encode(bendbsv_session *s, uint8_t fmt, const bendbsv_brc36_record *rec, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc36_encode(sess_t(s), fmt, rec, out, cap, olen); }
bendbsv_status bendbsv_session_brc36_decode(bendbsv_session *s, uint8_t fmt, const uint8_t *p, size_t plen, bendbsv_brc36_decoded *meta, uint8_t *sc, size_t scap, uint8_t *tx, size_t tcap)
{ return impl_brc36_decode(sess_t(s), fmt, p, plen, meta, sc, scap, tx, tcap); }
bendbsv_status bendbsv_session_brc36_verify(bendbsv_session *s, uint8_t fmt, const uint8_t *p, size_t plen, const bendbsv_spv_options *o, bendbsv_verified_outpoint *out, uint8_t *sc, size_t scap)
{ return impl_brc36_verify(sess_t(s), fmt, p, plen, o, out, sc, scap); }
bendbsv_status bendbsv_session_tsc_verify(bendbsv_session *s, const uint8_t *proof, size_t len, const bendbsv_tsc_verify_options *o, bendbsv_tsc_verified *out)
{ return impl_tsc_verify(sess_t(s), proof, len, o, out); }
bendbsv_status bendbsv_session_verify_spv(bendbsv_session *s, const uint8_t *pkg, size_t len, const bendbsv_spv_options *o, bendbsv_result *r)
{ return impl_verify_spv(sess_t(s), pkg, len, o, r); }
bendbsv_status bendbsv_session_verify_spv_with_known(bendbsv_session *s, const uint8_t *pkg, size_t len, const bendbsv_spv_options *o, const bendbsv_known_parent *kp, size_t klen, bendbsv_known_spv_result *r)
{ return impl_verify_spv_with_known(sess_t(s), pkg, len, o, kp, klen, r); }
bendbsv_status bendbsv_session_verify_spv_at_heights(bendbsv_session *s, const uint8_t *pkg, size_t len,
    const bendbsv_sparse_spv_options *o, bendbsv_result *r)
{ return impl_verify_spv_at_heights(sess_t(s), pkg, len, o, r); }
bendbsv_status bendbsv_session_beef_required_heights(bendbsv_session *s, const uint8_t *pkg, size_t len,
    uint64_t *heights, size_t capacity, size_t *height_count)
{ return impl_beef_required_heights(sess_t(s), pkg, len, heights, capacity, height_count); }
bendbsv_status bendbsv_session_beef_merge(bendbsv_session *s, const uint8_t *left, size_t left_len,
    const uint8_t *right, size_t right_len, uint8_t *out, size_t capacity, size_t *out_len)
{ return impl_beef_merge(sess_t(s), left, left_len, right, right_len, out, capacity, out_len); }
bendbsv_status bendbsv_session_atomic_beef_decode(bendbsv_session *s, const uint8_t *pkg, size_t len,
    uint8_t subject[32], uint8_t *beef, size_t capacity, size_t *beef_len)
{ return impl_atomic_beef_decode(sess_t(s), pkg, len, subject, beef, capacity, beef_len); }
bendbsv_status bendbsv_session_atomic_beef_encode(bendbsv_session *s, const uint8_t subject[32],
    const uint8_t *beef, size_t len, uint8_t *out, size_t capacity, size_t *out_len)
{ return impl_atomic_beef_encode(sess_t(s), subject, beef, len, out, capacity, out_len); }
bendbsv_status bendbsv_session_header_chain_verify_batch(bendbsv_session *s, const bendbsv_chain_tip *tip, const uint8_t (*headers)[80], size_t header_count, bendbsv_header_batch_result *r)
{ return impl_header_chain_verify_batch(sess_t(s), tip, headers, header_count, r); }
bendbsv_status bendbsv_session_header_chain_verify_mainnet_batch(bendbsv_session *s,
    const bendbsv_mainnet_state *prior, const uint8_t (*headers)[80],
    size_t count, bendbsv_chain_tip *tip, bendbsv_mainnet_state *next)
{ return impl_header_chain_verify_mainnet_batch(sess_t(s), prior, headers, count, tip, next); }

bendbsv_status bendbsv_session_header_chain_compare_fork(bendbsv_session *s, const bendbsv_chain_tip *anc, const uint8_t (*cur)[80], size_t cur_n, const uint8_t (*cand)[80], size_t cand_n, bendbsv_fork_decision *r)
{ return impl_header_chain_compare_fork(sess_t(s), anc, cur, cur_n, cand, cand_n, r); }
bendbsv_status bendbsv_session_hash(bendbsv_session *s, uint8_t alg, const uint8_t *d, size_t n, uint8_t *out, size_t cap, size_t *olen)
{ return impl_hash(sess_t(s), alg, d, n, out, cap, olen); }
bendbsv_status bendbsv_session_public_key_from_private(bendbsv_session *s, const uint8_t priv[32], uint8_t pub[33])
{ return impl_public_key_from_private(sess_t(s), priv, pub); }
bendbsv_status bendbsv_session_ecdsa_sign(bendbsv_session *s, const uint8_t dig[32], const uint8_t priv[32], uint8_t low_s, uint8_t *out, size_t cap, size_t *olen)
{ return impl_ecdsa_sign(sess_t(s), dig, priv, low_s, out, cap, olen); }
bendbsv_status bendbsv_session_ecdsa_verify(bendbsv_session *s, const uint8_t dig[32], const uint8_t *sig, size_t slen, const uint8_t *pub, size_t plen, uint8_t low_s)
{ return impl_ecdsa_verify(sess_t(s), dig, sig, slen, pub, plen, low_s); }
bendbsv_status bendbsv_session_brc42_recipient_public(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33])
{ return impl_brc42(sess_t(s), 2, priv, pub, plen, inv, ilen, NULL, out, 33, NULL); }
bendbsv_status bendbsv_session_brc42_sign_digest(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, const uint8_t digest[32], uint8_t *der_out, size_t der_cap, size_t *der_len)
{ return impl_brc42(sess_t(s), 3, priv, pub, plen, inv, ilen, digest, der_out, der_cap, der_len); }
bendbsv_status bendbsv_session_brc42_derive_private(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[32])
{ return impl_brc42(sess_t(s), 0, priv, pub, plen, inv, ilen, NULL, out, 32, NULL); }
bendbsv_status bendbsv_session_brc42_derive_public(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33])
{ return impl_brc42(sess_t(s), 1, priv, pub, plen, inv, ilen, NULL, out, 33, NULL); }
bendbsv_status bendbsv_session_hmac_sha256(bendbsv_session *s, const uint8_t *k, size_t klen, const uint8_t *d, size_t dlen, uint8_t mac[32])
{ return impl_hmac_sha256(sess_t(s), k, klen, d, dlen, mac); }
bendbsv_status bendbsv_session_aes_gcm_encrypt(bendbsv_session *s, const uint8_t *k, size_t klen, const uint8_t *iv, size_t ivlen, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t tag[16], uint8_t *ct, size_t ctcap)
{ return impl_aes_gcm_encrypt(sess_t(s), k, klen, iv, ivlen, aad, aadlen, pt, ptlen, tag, ct, ctcap); }
bendbsv_status bendbsv_session_aes_gcm_decrypt(bendbsv_session *s, const uint8_t *k, size_t klen, const uint8_t *iv, size_t ivlen, const uint8_t *aad, size_t aadlen, const uint8_t tag[16], const uint8_t *ct, size_t ctlen, uint8_t *pt, size_t ptcap)
{ return impl_aes_gcm_decrypt(sess_t(s), k, klen, iv, ivlen, aad, aadlen, tag, ct, ctlen, pt, ptcap); }
bendbsv_status bendbsv_session_hd_master(bendbsv_session *s, const uint8_t *seed, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_hd_master(sess_t(s), seed, slen, out, cap, olen); }
bendbsv_status bendbsv_session_hd_derive_child(bendbsv_session *s, const char *kb58, uint32_t idx, char *out, size_t cap, size_t *olen)
{ return impl_hd_derive_child(sess_t(s), kb58, idx, out, cap, olen); }
bendbsv_status bendbsv_session_hd_neuter(bendbsv_session *s, const char *xprv, char *out, size_t cap, size_t *olen)
{ return impl_hd_neuter(sess_t(s), xprv, out, cap, olen); }
bendbsv_status bendbsv_session_mnemonic_from_entropy(bendbsv_session *s, const uint8_t *ent, size_t elen, char *out, size_t cap, size_t *olen)
{ return impl_mnemonic_from_entropy(sess_t(s), ent, elen, out, cap, olen); }
bendbsv_status bendbsv_session_seed_from_mnemonic(bendbsv_session *s, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[64])
{ return impl_seed_from_mnemonic(sess_t(s), 4, m, pp, pplen, out); }
bendbsv_status bendbsv_session_brc157_seed_from_mnemonic(bendbsv_session *s, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[64])
{ return impl_seed_from_mnemonic(sess_t(s), 6, m, pp, pplen, out); }
bendbsv_status bendbsv_session_brc75_key_from_mnemonic(bendbsv_session *s, const char *m, const uint8_t *pp, size_t pplen, uint8_t out[32])
{ return impl_brc75_key_from_mnemonic(sess_t(s), m, pp, pplen, out); }
bendbsv_status bendbsv_session_split_recovery_shares(bendbsv_session *s, const uint8_t *key, size_t klen, uint32_t n, uint32_t m, const uint8_t *seed, size_t slen, const uint8_t *tape, size_t tlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_split_recovery_shares(sess_t(s), key, klen, n, m, seed, slen, tape, tlen, out, cap, olen); }
bendbsv_status bendbsv_session_reconstruct_recovery_shares(bendbsv_session *s, const bendbsv_recovery_share *shares, size_t count, uint8_t key_out[32])
{ return impl_reconstruct_recovery_shares(sess_t(s), (const share_field *)shares, count, key_out); }
bendbsv_status bendbsv_session_recover_entropy(bendbsv_session *s, const char *tag, const uint8_t *key, size_t klen, int width, uint8_t *out, size_t cap, size_t *olen)
{ return impl_recover_entropy_mnemonic(sess_t(s), 9, tag, key, klen, width, out, cap, olen); }
bendbsv_status bendbsv_session_recover_mnemonic(bendbsv_session *s, const char *tag, const uint8_t *key, size_t klen, int width, char *out, size_t cap, size_t *olen)
{ return impl_recover_mnemonic_cstr(sess_t(s), tag, key, klen, width, out, cap, olen); }
bendbsv_status bendbsv_session_seed_from_recovery_shares(bendbsv_session *s, const bendbsv_recovery_share *shares, size_t count, int width, const uint8_t *pp, size_t pplen, uint8_t seed_out[64])
{ return impl_seed_from_recovery_shares(sess_t(s), (const share_field *)shares, count, width, pp, pplen, seed_out); }
bendbsv_status bendbsv_session_p2pkh_lock_script(bendbsv_session *s, const uint8_t h160[20], uint8_t out[25])
{ return impl_p2pkh_lock_script(sess_t(s), h160, out); }
bendbsv_status bendbsv_session_p2pkh_unlock_script(bendbsv_session *s, const uint8_t *sig, size_t slen, uint8_t st, const uint8_t *pub, size_t plen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_p2pkh_unlock_script(sess_t(s), sig, slen, st, pub, plen, out, cap, olen); }
bendbsv_status bendbsv_session_p2pkh_address_encode(bendbsv_session *s, uint8_t net, const uint8_t h160[20], char *out, size_t cap, size_t *olen)
{ return impl_p2pkh_address_encode(sess_t(s), net, h160, out, cap, olen); }
bendbsv_status bendbsv_session_p2pkh_address_decode(bendbsv_session *s, const char *addr, size_t alen, int net, uint8_t hash_out[20], uint8_t script_out[25], uint8_t *detected_out)
{ return impl_p2pkh_address_decode(sess_t(s), addr, alen, net, hash_out, script_out, detected_out); }
bendbsv_status bendbsv_session_p2pkh_locking_script_to_address(bendbsv_session *s, uint8_t net, const uint8_t *sc, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_p2pkh_locking_script_to_address(sess_t(s), net, sc, slen, out, cap, olen); }
bendbsv_status bendbsv_session_tx_frame_decode_exact(bendbsv_session *s, const uint8_t *fr, size_t flen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(sess_t(s), 0, fr, flen, out, cap, olen); }
bendbsv_status bendbsv_session_tx_frame_decode_stream(bendbsv_session *s, const uint8_t *fr, size_t flen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(sess_t(s), 1, fr, flen, out, cap, olen); }
bendbsv_status bendbsv_session_tx_frame_encode_raw(bendbsv_session *s, const uint8_t *raw, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_tx_frame(sess_t(s), 2, raw, rlen, out, cap, olen); }
bendbsv_status bendbsv_session_bump_validate(bendbsv_session *s, const uint8_t *b, size_t blen, uint64_t *bh, uint8_t *th, uint8_t root[32])
{ return impl_bump_validate(sess_t(s), b, blen, bh, th, root); }
bendbsv_status bendbsv_session_bump_combine(bendbsv_session *s, const uint8_t *l, size_t llen, const uint8_t *r, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_combine(sess_t(s), l, llen, r, rlen, out, cap, olen); }
bendbsv_status bendbsv_session_bump_to_json(bendbsv_session *s, const uint8_t *b, size_t blen, char *out, size_t cap, size_t *olen)
{ return impl_bump_to_json(sess_t(s), b, blen, out, cap, olen); }
bendbsv_status bendbsv_session_bump_from_json(bendbsv_session *s, const char *j, size_t jlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_bytes(sess_t(s), 3, (const uint8_t *)j, jlen, out, cap, olen); }
bendbsv_status bendbsv_session_bump_trim(bendbsv_session *s, const uint8_t *b, size_t blen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_bump_bytes(sess_t(s), 4, b, blen, out, cap, olen); }
bendbsv_status bendbsv_session_asm_encode(bendbsv_session *s, const uint8_t *sc, size_t slen, char *out, size_t cap, size_t *olen)
{ return impl_asm_encode(sess_t(s), sc, slen, out, cap, olen); }
bendbsv_status bendbsv_session_asm_decode(bendbsv_session *s, const char *txt, uint8_t *out, size_t cap, size_t *olen)
{ return impl_asm_decode(sess_t(s), txt, out, cap, olen); }
bendbsv_status bendbsv_session_sighash_digest(bendbsv_session *s, const uint8_t *raw, size_t rlen, uint32_t idx, uint64_t sat, const uint8_t *sub, size_t slen, uint32_t scope, uint8_t out[32])
{ return impl_sighash_digest(sess_t(s), raw, rlen, idx, sat, sub, slen, scope, out); }
bendbsv_status bendbsv_session_build_distribution(bendbsv_session *session, uint8_t mode,
    const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen)
{
    if (mode < BENDBSV_DISTRIBUTE_SWEEP || mode > BENDBSV_DISTRIBUTE_CONSOLIDATE)
        return BENDBSV_BAD_ARGUMENT;
    return impl_build_tx(sess_t(session), mode, 0, req, meta, out, cap, olen);
}

bendbsv_status bendbsv_session_build_tx_with_required(bendbsv_session *s, const bendbsv_build_tx_request *req,
    size_t required_count, bendbsv_build_tx_result *meta, uint8_t *out, size_t cap, size_t *olen)
{
    if (required_count == 0) return BENDBSV_BAD_ARGUMENT;
    return impl_build_tx(sess_t(s), 4, required_count, req, meta, out, cap, olen);
}

bendbsv_status bendbsv_session_beef_source_outputs(bendbsv_session *s, const uint8_t *beef, size_t beef_len,
    const uint8_t *points, size_t count, uint8_t *out, size_t cap, size_t *olen)
{ return impl_beef_source_outputs(sess_t(s), beef, beef_len, points, count, out, cap, olen); }

bendbsv_status bendbsv_session_build_tx(bendbsv_session *s, const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta, uint8_t *out, size_t cap, size_t *olen)
{ return impl_build_tx(sess_t(s), 0, 0, req, meta, out, cap, olen); }
bendbsv_status bendbsv_session_brc43_derive_bytes(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, size_t klen, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t wp, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc43_derive(sess_t(s), lvl, proto, kid, klen, cpm, cppub, cplen, fs, wp, priv, out, cap, olen); }
bendbsv_status bendbsv_session_brc43_derive(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t wp, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc43_derive(sess_t(s), lvl, proto, kid, kid ? strlen(kid) : 0, cpm, cppub, cplen, fs, wp, priv, out, cap, olen); }
bendbsv_status bendbsv_session_brc3_create_signature(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t dh, const uint8_t *pl, size_t pllen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc3_create_signature(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, dh, pl, pllen, priv, out, cap, olen); }
bendbsv_status bendbsv_session_brc3_verify_signature(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, uint8_t fs, uint8_t dh, const uint8_t *pl, size_t pllen, const uint8_t *sig, size_t slen, const uint8_t priv[32])
{ return impl_brc3_verify_signature(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, fs, dh, pl, pllen, sig, slen, priv); }
bendbsv_status bendbsv_session_brc2_encrypt(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *iv, size_t ivlen, const uint8_t *pt, size_t ptlen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc2_encrypt(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, iv, ivlen, pt, ptlen, priv, out, cap, olen); }
bendbsv_status bendbsv_session_brc2_decrypt(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *ct, size_t ctlen, const uint8_t priv[32], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc2_decrypt(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, ct, ctlen, priv, out, cap, olen); }
bendbsv_status bendbsv_session_brc2_create_hmac(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *d, size_t dlen, const uint8_t priv[32], uint8_t out[32])
{ return impl_brc2_create_hmac(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, d, dlen, priv, out); }
bendbsv_status bendbsv_session_brc2_verify_hmac(bendbsv_session *s, uint8_t lvl, const char *proto, const char *kid, uint8_t cpm, const uint8_t *cppub, size_t cplen, const uint8_t *d, size_t dlen, const uint8_t *mac, size_t mlen, const uint8_t priv[32])
{ return impl_brc2_verify_hmac(sess_t(s), lvl, proto, kid, cpm, cppub, cplen, d, dlen, mac, mlen, priv); }
bendbsv_status bendbsv_session_brc77_sign(bendbsv_session *s, uint8_t desig, const uint8_t priv[32], const uint8_t *vpub, size_t vlen, const uint8_t kid[32], const uint8_t *msg, size_t mlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc77_sign(sess_t(s), desig, priv, vpub, vlen, kid, msg, mlen, out, cap, olen); }
bendbsv_status bendbsv_session_brc77_verify(bendbsv_session *s, const uint8_t *env, size_t elen, const uint8_t *msg, size_t mlen, const uint8_t *rpriv, size_t rlen, uint8_t out[33])
{ return impl_brc77_verify(sess_t(s), env, elen, msg, mlen, rpriv, rlen, out); }
bendbsv_status bendbsv_session_brc78_encrypt(bendbsv_session *s, const uint8_t spriv[32], const uint8_t rpub[33], const uint8_t kid[32], const uint8_t iv[32], const uint8_t *pt, size_t ptlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc78_encrypt(sess_t(s), spriv, rpub, kid, iv, pt, ptlen, out, cap, olen); }
bendbsv_status bendbsv_session_brc78_decrypt(bendbsv_session *s, const uint8_t *env, size_t elen, const uint8_t rpriv[32], uint8_t spub[33], uint8_t *out, size_t cap, size_t *olen)
{ return impl_brc78_decrypt(sess_t(s), env, elen, rpriv, spub, out, cap, olen); }
bendbsv_status bendbsv_session_tx_input_outpoints(bendbsv_session *s,
    const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_tx_input_outpoints(sess_t(s), raw, raw_len, out, out_cap, out_len); }

bendbsv_status bendbsv_session_wallet_color207(bendbsv_session *session, const bendbsv_color_field *fields,
    size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_color207(sess_t(session), fields, count, out, cap, len); }

bendbsv_status bendbsv_session_wallet_nosend(bendbsv_session *session, uint8_t action,
    const bendbsv_nosend_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_nosend(sess_t(session), action, fields, count, out, cap, len); }

bendbsv_status bendbsv_session_wallet_observe_mined(bendbsv_session *s,
    const uint8_t *state, size_t state_len, const uint8_t *atomic, size_t atomic_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_observe_mined(sess_t(s), state, state_len, atomic, atomic_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_session_wallet_reconcile_chain(bendbsv_session *s,
    const uint8_t *state, size_t state_len, uint64_t tip, const bendbsv_canonical_header *headers, size_t header_count,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_reconcile_chain(sess_t(s), state, state_len, tip, headers, header_count, out, out_cap, out_len); }

bendbsv_status bendbsv_session_wallet_balance_breakdown(bendbsv_session *s,
    const uint8_t *state, size_t state_len, const uint8_t *basket, size_t basket_len, uint64_t *confirmed, uint64_t *pending)
{ return impl_wallet_balance_breakdown(sess_t(s), state, state_len, basket, basket_len, confirmed, pending); }

bendbsv_status bendbsv_session_wallet_create_action_at_heights(bendbsv_session *s,
    const uint8_t *state, size_t state_len,
    const uint8_t *ref, size_t ref_len, const uint8_t *draft, size_t draft_len,
    const uint8_t *payload, size_t payload_len, const uint8_t *beef, size_t beef_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_create_action_at_heights(sess_t(s), state, state_len, ref, ref_len, draft, draft_len, payload, payload_len, beef, beef_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_session_wallet_internalize_action_at_heights(bendbsv_session *s,
    const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t beef_len, const uint8_t priv[32], const uint8_t *specs, size_t specs_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_internalize_action_at_heights(sess_t(s), state, state_len, beef, beef_len, priv, specs, specs_len, options, out, out_cap, out_len); }

bendbsv_status bendbsv_session_wallet_create_action(bendbsv_session *s, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, const uint8_t *dtx, size_t dlen, const uint8_t *cp, size_t clen, const uint8_t *beef, size_t blen, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_create_action(sess_t(s), st, slen, ref, rlen, dtx, dlen, cp, clen, beef, blen, o, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_sign_action(bendbsv_session *s, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, const uint8_t *sp, size_t splen, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_sign_action(sess_t(s), st, slen, ref, rlen, sp, splen, o, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_abort_action(bendbsv_session *s, const uint8_t *st, size_t slen, const uint8_t *ref, size_t rlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_abort_action(sess_t(s), st, slen, ref, rlen, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_relinquish_output(bendbsv_session *s, const uint8_t *st, size_t slen, const uint8_t *basket, size_t blen, const uint8_t outpoint[36], uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_relinquish_output(sess_t(s), st, slen, basket, blen, outpoint, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_internalize_action(bendbsv_session *s, const uint8_t *st, size_t slen, const uint8_t *abeef, size_t alen, const uint8_t priv[32], const uint8_t *specs, size_t spl, const bendbsv_spv_options *o, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_internalize_action(sess_t(s), st, slen, abeef, alen, priv, specs, spl, o, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_page_beef(bendbsv_session *session, const uint8_t *page, size_t plen,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(sess_t(session), OP_WALLET_PAGE_BEEF, page, plen, beef, blen, options, out, cap, len); }

/* Pass the exact post-create state. Result is u16 LE reference length, raw reference, then partial Atomic BEEF. */
bendbsv_status bendbsv_session_wallet_signable_transaction(bendbsv_session *session, const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(sess_t(session), OP_WALLET_SIGNABLE, state, state_len, beef, blen, options, out, cap, len); }

/* Package a transaction with its parents. Verify the result before treating it as a signed payment. */
bendbsv_status bendbsv_session_wallet_action_beef(bendbsv_session *session, const uint8_t *raw_tx, size_t raw_tx_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_package(sess_t(session), OP_WALLET_ACTION_BEEF, raw_tx, raw_tx_len, beef, blen, options, out, cap, len); }

bendbsv_status bendbsv_session_wallet_list_outputs(bendbsv_session *s, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(sess_t(s), OP_WALLET_LIST_OUTPUTS, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_list_actions(bendbsv_session *s, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(sess_t(s), OP_WALLET_LIST_ACTIONS, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_atomic_subject(bendbsv_session *s, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap, size_t *olen)
{ return impl_wallet_query(sess_t(s), OP_WALLET_ATOMIC_SUBJECT, q, qlen, out, cap, olen); }
bendbsv_status bendbsv_session_wallet_receive_discover(bendbsv_session *s, const uint8_t *state, size_t slen, uint64_t index, const uint8_t *outpoint, size_t olen_, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_discover(sess_t(s), state, slen, index, outpoint, olen_, ingestion, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_adopt(bendbsv_session *s, const uint8_t *candidate, size_t clen, const uint8_t *live, size_t llen, int saved, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_adopt(sess_t(s), candidate, clen, live, llen, saved, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_allocate(bendbsv_session *s, const uint8_t *state, size_t slen, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_allocate(sess_t(s), state, slen, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_unsee(bendbsv_session *s, const uint8_t *state, size_t slen, uint64_t index, const uint8_t *outpoint, size_t olen_, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_unsee(sess_t(s), state, slen, index, outpoint, olen_, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_decide(bendbsv_session *s, const uint8_t *state, size_t slen, const uint8_t *event, size_t elen, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_decide(sess_t(s), state, slen, event, elen, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_finish(bendbsv_session *s, const uint8_t *state, size_t slen, const uint8_t *event, size_t elen, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_finish(sess_t(s), state, slen, event, elen, ingestion, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_prune(bendbsv_session *s, const uint8_t *state, size_t slen, const uint8_t *stale, size_t stale_len, const uint8_t *funded, size_t funded_len, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_prune(sess_t(s), state, slen, stale, stale_len, funded, funded_len, ingestion, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_deep_resurrect(bendbsv_session *s, const uint8_t *state, size_t slen, uint64_t index, int funded, uint8_t ingestion, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_deep_resurrect(sess_t(s), state, slen, index, funded, ingestion, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_recover(bendbsv_session *s, const uint8_t *state, size_t slen, int force, uint64_t counter, uint32_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_recover(sess_t(s), state, slen, force, counter, count, out, cap, len); }
bendbsv_status bendbsv_session_wallet_receive_gap(bendbsv_session *s, const uint8_t *state, size_t slen, int force, const uint8_t *progress, size_t plen, uint32_t gap_limit, const uint8_t *observations, size_t olen_, uint64_t frontier, uint8_t *out, size_t cap, size_t *len)
{ return impl_wallet_receive_gap(sess_t(s), state, slen, force, progress, plen, gap_limit, observations, olen_, frontier, out, cap, len); }
bendbsv_status bendbsv_session_wallet_wire100_request(bendbsv_session *s, const uint8_t *frame, size_t flen, uint8_t *code, char *orig, size_t ocap, size_t *olen, uint8_t *canon, size_t ccap, size_t *clen)
{ return impl_wallet_wire100_request(sess_t(s), frame, flen, code, orig, ocap, olen, canon, ccap, clen); }
bendbsv_status bendbsv_session_wallet_wire100_response(bendbsv_session *s, uint8_t code, uint8_t flags, const uint8_t *frame, size_t flen, uint8_t *err, uint8_t *canon, size_t ccap, size_t *clen)
{ return impl_wallet_wire100_response(sess_t(s), code, flags, frame, flen, err, canon, ccap, clen); }
bendbsv_status bendbsv_session_brc103(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_brc103(sess_t(s), op, fields, count, out, cap, len); }
bendbsv_status bendbsv_session_brc104(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_brc104(sess_t(s), op, fields, count, out, cap, len); }
bendbsv_status bendbsv_session_brc116(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_brc116(sess_t(s), op, fields, count, out, cap, len); }
bendbsv_status bendbsv_session_brc69_linkage(bendbsv_session *s, const uint8_t *meta, size_t meta_len, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_brc69_linkage(sess_t(s), meta, meta_len, fields, count, out, cap, len); }
bendbsv_status bendbsv_session_vault154(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_spine_e_op(sess_t(s), OP_VAULT154, op, fields, count, 130, out, cap, len); }
bendbsv_status bendbsv_session_wallet_data(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_spine_e_op(sess_t(s), OP_WALLET_DATA, op, fields, count, 33, out, cap, len); }
bendbsv_status bendbsv_session_gasp76(bendbsv_session *s, uint8_t op, const bendbsv_auth_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len)
{ return impl_spine_e_op(sess_t(s), OP_GASP76, op, fields, count, 13 + BENDBSV_MAX_HEADERS, out, cap, len); }
