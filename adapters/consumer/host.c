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

static bendbsv_status execute_raw(const char *path, uint8_t op, const field *fields,
                                  size_t count, size_t fixed_payload,
                                  uint8_t *payload_out, size_t payload_cap,
                                  size_t *payload_len) {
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
    uint8_t reply[FRAME_SIZE + BENDBSV_MAX_REPLY_BYTES + 1];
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

    size_t declared = read_le(reply + 6, 2);
    if (reply[5] != BENDBSV_OK) {
        if ((size_t)len != FRAME_SIZE || declared != 0)
            return BENDBSV_WORKER_PROTOCOL;
        return reply[5];
    }
    if ((size_t)len != FRAME_SIZE + declared || declared > BENDBSV_MAX_REPLY_BYTES)
        return BENDBSV_WORKER_PROTOCOL;
    if (fixed_payload != (size_t)-1 && declared != fixed_payload)
        return BENDBSV_WORKER_PROTOCOL;
    if (payload_len) *payload_len = declared;
    if (declared > payload_cap) return BENDBSV_BUFFER_TOO_SMALL;
    if (declared > 0 && payload_out)
        memcpy(payload_out, reply + FRAME_SIZE, declared);
    return BENDBSV_OK;
}

static bendbsv_status execute_result(const char *path, uint8_t op, const field *fields,
                                     size_t count, bendbsv_result *result) {
    uint8_t out[RESULT_SIZE];
    size_t got = 0;
    bendbsv_status st = execute_raw(path, op, fields, count, RESULT_SIZE, out, sizeof out, &got);
    if (st == BENDBSV_OK) {
        memcpy(result->txid, out, sizeof result->txid);
        memcpy(result->amount_le, out + sizeof result->txid, sizeof result->amount_le);
    }
    return st;
}

static bendbsv_status execute_cstr(const char *path, uint8_t op, const field *fields,
                                   size_t count, char *out, size_t out_cap, size_t *out_len) {
    uint8_t tmp[BENDBSV_MAX_REPLY_BYTES];
    size_t got = 0;
    bendbsv_status st = execute_raw(path, op, fields, count, (size_t)-1, tmp, sizeof tmp, &got);
    if (st != BENDBSV_OK) return st;
    if (out_len) *out_len = got;
    if (got + 1 > out_cap) return BENDBSV_BUFFER_TOO_SMALL;
    if (got > 0) memcpy(out, tmp, got);
    out[got] = '\0';
    return BENDBSV_OK;
}

static int valid_worker(const char *worker) {
    return worker && worker[0] == '/';
}

static int valid_buf(const uint8_t *p, size_t len) {
    return p != NULL || len == 0;
}

/* --- BRC-12 & BRC-67 (ABI v1 baseline) --- */

bendbsv_status bendbsv_inspect_raw_tx(const char *worker, const uint8_t *raw,
                                      size_t raw_len, bendbsv_result *result) {
    if (!valid_worker(worker) || !valid_buf(raw, raw_len) || !result) return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field input = {raw, raw_len};
    return execute_result(worker, RAW, &input, 1, result);
}

bendbsv_status bendbsv_verify_receipt(const char *worker, const uint8_t *receipt,
                                      size_t receipt_len,
                                      const bendbsv_receipt_options *o,
                                      bendbsv_result *result) {
    if (!valid_worker(worker) || !valid_buf(receipt, receipt_len) || !result || !o ||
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
    return execute_result(worker, RECEIPT, fields, RECEIPT_FIELDS + o->header_count, result);
}

/* --- BRC-9 / BRC-62 general SPV --- */

bendbsv_status bendbsv_verify_spv(const char *worker, const uint8_t *pkg,
                                  size_t pkg_len,
                                  const bendbsv_spv_options *o,
                                  bendbsv_result *result) {
    if (!valid_worker(worker) || !valid_buf(pkg, pkg_len) || !result || !o ||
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
    return execute_result(worker, OP_SPV, fields, SPV_FIELDS + o->header_count, result);
}

/* --- Hashing, secp256k1 keys, ECDSA, BRC-42, HMAC & AES-GCM --- */

bendbsv_status bendbsv_hash(const char *worker, uint8_t alg,
                            const uint8_t *data, size_t data_len,
                            uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_worker(worker) || alg > BENDBSV_HASH_RIPEMD160 || !valid_buf(data, data_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (data_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    size_t expected = (alg == BENDBSV_HASH_SHA256 || alg == BENDBSV_HASH_HASH256) ? 32 : 20;
    field fields[2] = {{&alg, 1}, {data, data_len}};
    return execute_raw(worker, OP_HASH, fields, 2, expected, out, out_cap, out_len);
}

bendbsv_status bendbsv_public_key_from_private(const char *worker,
                                               const uint8_t priv[32],
                                               uint8_t pub_out[33]) {
    if (!valid_worker(worker) || !priv || !pub_out) return BENDBSV_BAD_ARGUMENT;
    field fields[1] = {{priv, 32}};
    return execute_raw(worker, OP_PUBKEY, fields, 1, 33, pub_out, 33, NULL);
}

bendbsv_status bendbsv_ecdsa_sign(const char *worker,
                                  const uint8_t digest[32],
                                  const uint8_t priv[32], uint8_t low_s,
                                  uint8_t *der_out, size_t der_cap,
                                  size_t *der_len) {
    if (!valid_worker(worker) || !digest || !priv || low_s > 1 || (!der_out && der_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    field fields[3] = {{&low_s, 1}, {digest, 32}, {priv, 32}};
    return execute_raw(worker, OP_ECDSA_SIGN, fields, 3, (size_t)-1, der_out, der_cap, der_len);
}

bendbsv_status bendbsv_ecdsa_verify(const char *worker,
                                    const uint8_t digest[32],
                                    const uint8_t *der_sig, size_t der_len,
                                    const uint8_t *pub_sec, size_t pub_len,
                                    uint8_t low_s) {
    if (!valid_worker(worker) || !digest || !der_sig || der_len == 0 || !pub_sec ||
        (pub_len != 33 && pub_len != 65) || low_s > 1) return BENDBSV_BAD_ARGUMENT;
    if (der_len > 80) return BENDBSV_CRYPTO_INVALID;
    field fields[4] = {{&low_s, 1}, {digest, 32}, {der_sig, der_len}, {pub_sec, pub_len}};
    uint8_t flag = 0;
    bendbsv_status st = execute_raw(worker, OP_ECDSA_VERIFY, fields, 4, 1, &flag, 1, NULL);
    if (st == BENDBSV_OK && flag != 1) return BENDBSV_WORKER_PROTOCOL;
    return st;
}

bendbsv_status bendbsv_brc42_derive_private(const char *worker,
                                            const uint8_t priv[32],
                                            const uint8_t *pub_sec, size_t pub_len,
                                            const uint8_t *invoice, size_t invoice_len,
                                            uint8_t child_priv_out[32]) {
    if (!valid_worker(worker) || !priv || !pub_sec || (pub_len != 33 && pub_len != 65) ||
        !valid_buf(invoice, invoice_len) || !child_priv_out) return BENDBSV_BAD_ARGUMENT;
    if (invoice_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode = 0;
    field fields[4] = {{&mode, 1}, {priv, 32}, {pub_sec, pub_len}, {invoice, invoice_len}};
    return execute_raw(worker, OP_BRC42, fields, 4, 32, child_priv_out, 32, NULL);
}

bendbsv_status bendbsv_brc42_derive_public(const char *worker,
                                           const uint8_t priv[32],
                                           const uint8_t *pub_sec, size_t pub_len,
                                           const uint8_t *invoice, size_t invoice_len,
                                           uint8_t child_pub_out[33]) {
    if (!valid_worker(worker) || !priv || !pub_sec || (pub_len != 33 && pub_len != 65) ||
        !valid_buf(invoice, invoice_len) || !child_pub_out) return BENDBSV_BAD_ARGUMENT;
    if (invoice_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t mode = 1;
    field fields[4] = {{&mode, 1}, {priv, 32}, {pub_sec, pub_len}, {invoice, invoice_len}};
    return execute_raw(worker, OP_BRC42, fields, 4, 33, child_pub_out, 33, NULL);
}

bendbsv_status bendbsv_hmac_sha256(const char *worker,
                                   const uint8_t *key, size_t key_len,
                                   const uint8_t *data, size_t data_len,
                                   uint8_t mac_out[32]) {
    if (!valid_worker(worker) || !valid_buf(key, key_len) || !valid_buf(data, data_len) || !mac_out)
        return BENDBSV_BAD_ARGUMENT;
    if (key_len > BENDBSV_MAX_DATA_BYTES || data_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{key, key_len}, {data, data_len}};
    return execute_raw(worker, OP_HMAC, fields, 2, 32, mac_out, 32, NULL);
}

bendbsv_status bendbsv_aes_gcm_encrypt(const char *worker,
                                       const uint8_t *key, size_t key_len,
                                       const uint8_t *iv, size_t iv_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t *pt, size_t pt_len,
                                       uint8_t tag_out[16],
                                       uint8_t *ct_out, size_t ct_cap) {
    if (!valid_worker(worker) || !key || (key_len != 16 && key_len != 24 && key_len != 32) ||
        !iv || iv_len == 0 || !valid_buf(aad, aad_len) || !valid_buf(pt, pt_len) ||
        !tag_out || (!ct_out && pt_len > 0)) return BENDBSV_BAD_ARGUMENT;
    if (iv_len > BENDBSV_MAX_DATA_BYTES || aad_len > BENDBSV_MAX_DATA_BYTES ||
        pt_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    if (ct_cap < pt_len) return BENDBSV_BUFFER_TOO_SMALL;
    uint8_t tmp[16 + BENDBSV_MAX_DATA_BYTES];
    field fields[4] = {{key, key_len}, {iv, iv_len}, {aad, aad_len}, {pt, pt_len}};
    bendbsv_status st = execute_raw(worker, OP_GCM_ENC, fields, 4, 16 + pt_len, tmp, sizeof tmp, NULL);
    if (st == BENDBSV_OK) {
        memcpy(tag_out, tmp, 16);
        if (pt_len > 0) memcpy(ct_out, tmp + 16, pt_len);
    }
    return st;
}

bendbsv_status bendbsv_aes_gcm_decrypt(const char *worker,
                                       const uint8_t *key, size_t key_len,
                                       const uint8_t *iv, size_t iv_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t tag[16],
                                       const uint8_t *ct, size_t ct_len,
                                       uint8_t *pt_out, size_t pt_cap) {
    if (!valid_worker(worker) || !key || (key_len != 16 && key_len != 24 && key_len != 32) ||
        !iv || iv_len == 0 || !valid_buf(aad, aad_len) || !tag || !valid_buf(ct, ct_len) ||
        (!pt_out && ct_len > 0)) return BENDBSV_BAD_ARGUMENT;
    if (iv_len > BENDBSV_MAX_DATA_BYTES || aad_len > BENDBSV_MAX_DATA_BYTES ||
        ct_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    if (pt_cap < ct_len) return BENDBSV_BUFFER_TOO_SMALL;
    field fields[5] = {{key, key_len}, {iv, iv_len}, {aad, aad_len}, {tag, 16}, {ct, ct_len}};
    return execute_raw(worker, OP_GCM_DEC, fields, 5, ct_len, pt_out, pt_cap, NULL);
}

/* --- BRC-32 HD & BRC-75 Mnemonics --- */

bendbsv_status bendbsv_hd_master(const char *worker,
                                 const uint8_t *seed, size_t seed_len,
                                 char *xprv_out, size_t xprv_cap,
                                 size_t *xprv_len) {
    if (!valid_worker(worker) || !valid_buf(seed, seed_len) || (!xprv_out && xprv_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (seed_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 0;
    field fields[2] = {{&sub, 1}, {seed, seed_len}};
    return execute_cstr(worker, OP_HD, fields, 2, xprv_out, xprv_cap, xprv_len);
}

bendbsv_status bendbsv_hd_derive_child(const char *worker,
                                       const char *key_b58, uint32_t index,
                                       char *child_out, size_t child_cap,
                                       size_t *child_len) {
    if (!valid_worker(worker) || !key_b58 || (!child_out && child_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t klen = strlen(key_b58);
    if (klen > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 1;
    uint8_t idx[4];
    le(idx, 4, index);
    field fields[3] = {{&sub, 1}, {(const uint8_t *)key_b58, klen}, {idx, 4}};
    return execute_cstr(worker, OP_HD, fields, 3, child_out, child_cap, child_len);
}

bendbsv_status bendbsv_hd_neuter(const char *worker, const char *xprv_b58,
                                 char *xpub_out, size_t xpub_cap,
                                 size_t *xpub_len) {
    if (!valid_worker(worker) || !xprv_b58 || (!xpub_out && xpub_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t klen = strlen(xprv_b58);
    if (klen > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 2;
    field fields[2] = {{&sub, 1}, {(const uint8_t *)xprv_b58, klen}};
    return execute_cstr(worker, OP_HD, fields, 2, xpub_out, xpub_cap, xpub_len);
}

bendbsv_status bendbsv_mnemonic_from_entropy(const char *worker,
                                             const uint8_t *entropy,
                                             size_t entropy_len,
                                             char *mnemonic_out,
                                             size_t mnemonic_cap,
                                             size_t *mnemonic_len) {
    if (!valid_worker(worker) || !valid_buf(entropy, entropy_len) || (!mnemonic_out && mnemonic_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (entropy_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 3;
    field fields[2] = {{&sub, 1}, {entropy, entropy_len}};
    return execute_cstr(worker, OP_HD, fields, 2, mnemonic_out, mnemonic_cap, mnemonic_len);
}

bendbsv_status bendbsv_seed_from_mnemonic(const char *worker,
                                          const char *mnemonic,
                                          const uint8_t *passphrase,
                                          size_t passphrase_len,
                                          uint8_t seed_out[64]) {
    if (!valid_worker(worker) || !mnemonic || !valid_buf(passphrase, passphrase_len) || !seed_out)
        return BENDBSV_BAD_ARGUMENT;
    size_t mlen = strlen(mnemonic);
    if (mlen > BENDBSV_MAX_DATA_BYTES || passphrase_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 4;
    field fields[3] = {{&sub, 1}, {(const uint8_t *)mnemonic, mlen}, {passphrase, passphrase_len}};
    return execute_raw(worker, OP_HD, fields, 3, 64, seed_out, 64, NULL);
}

bendbsv_status bendbsv_brc75_key_from_mnemonic(const char *worker,
                                               const char *mnemonic,
                                               const uint8_t *passphrase,
                                               size_t passphrase_len,
                                               uint8_t key_out[32]) {
    if (!valid_worker(worker) || !mnemonic || !valid_buf(passphrase, passphrase_len) || !key_out)
        return BENDBSV_BAD_ARGUMENT;
    size_t mlen = strlen(mnemonic);
    if (mlen > BENDBSV_MAX_DATA_BYTES || passphrase_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 5;
    field fields[3] = {{&sub, 1}, {(const uint8_t *)mnemonic, mlen}, {passphrase, passphrase_len}};
    return execute_raw(worker, OP_HD, fields, 3, 32, key_out, 32, NULL);
}

/* --- Scripts (BRC-16 / BRC-106) --- */

bendbsv_status bendbsv_p2pkh_lock_script(const char *worker,
                                         const uint8_t hash160[20],
                                         uint8_t script_out[25]) {
    if (!valid_worker(worker) || !hash160 || !script_out) return BENDBSV_BAD_ARGUMENT;
    uint8_t sub = 0;
    field fields[2] = {{&sub, 1}, {hash160, 20}};
    return execute_raw(worker, OP_SCRIPT, fields, 2, 25, script_out, 25, NULL);
}

bendbsv_status bendbsv_p2pkh_unlock_script(const char *worker,
                                           const uint8_t *der_sig, size_t der_len,
                                           uint8_t sighash_type,
                                           const uint8_t *pub_sec, size_t pub_len,
                                           uint8_t *script_out, size_t script_cap,
                                           size_t *script_len) {
    if (!valid_worker(worker) || !der_sig || der_len == 0 || !pub_sec ||
        (pub_len != 33 && pub_len != 65) || (!script_out && script_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (der_len > 80) return BENDBSV_INVALID_FORMAT;
    uint8_t sub = 1;
    field fields[4] = {{&sub, 1}, {&sighash_type, 1}, {der_sig, der_len}, {pub_sec, pub_len}};
    return execute_raw(worker, OP_SCRIPT, fields, 4, (size_t)-1, script_out, script_cap, script_len);
}

bendbsv_status bendbsv_asm_encode(const char *worker,
                                  const uint8_t *script, size_t script_len,
                                  char *asm_out, size_t asm_cap,
                                  size_t *asm_len) {
    if (!valid_worker(worker) || !valid_buf(script, script_len) || (!asm_out && asm_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 2;
    field fields[2] = {{&sub, 1}, {script, script_len}};
    return execute_cstr(worker, OP_SCRIPT, fields, 2, asm_out, asm_cap, asm_len);
}

bendbsv_status bendbsv_asm_decode(const char *worker, const char *asm_text,
                                  uint8_t *script_out, size_t script_cap,
                                  size_t *script_len) {
    if (!valid_worker(worker) || !asm_text || (!script_out && script_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t len = strlen(asm_text);
    if (len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t sub = 3;
    field fields[2] = {{&sub, 1}, {(const uint8_t *)asm_text, len}};
    return execute_raw(worker, OP_SCRIPT, fields, 2, (size_t)-1, script_out, script_cap, script_len);
}

/* --- BIP-143/FORKID sighash & BRC-221 transaction builder --- */

bendbsv_status bendbsv_sighash_digest(const char *worker,
                                      const uint8_t *raw_tx, size_t raw_len,
                                      uint32_t input_index,
                                      uint64_t source_satoshis,
                                      const uint8_t *subscript,
                                      size_t subscript_len,
                                      uint32_t sighash_scope,
                                      uint8_t digest_out[32]) {
    if (!valid_worker(worker) || !valid_buf(raw_tx, raw_len) ||
        !valid_buf(subscript, subscript_len) || !digest_out) return BENDBSV_BAD_ARGUMENT;
    if (raw_len > BENDBSV_MAX_RAW_BYTES || subscript_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[8];
    le(meta, 4, input_index);
    le(meta + 4, 4, sighash_scope);
    uint8_t sat[8];
    le(sat, 8, source_satoshis);
    field fields[4] = {{meta, 8}, {sat, 8}, {subscript, subscript_len}, {raw_tx, raw_len}};
    return execute_raw(worker, OP_SIGHASH, fields, 4, 32, digest_out, 32, NULL);
}

bendbsv_status bendbsv_build_tx(const char *worker,
                                const bendbsv_build_tx_request *req,
                                bendbsv_build_tx_result *meta_out,
                                uint8_t *raw_tx_out, size_t raw_tx_cap,
                                size_t *raw_tx_len) {
    if (!valid_worker(worker) || !req || !meta_out || req->has_change > 1 ||
        !valid_buf(req->change_script, req->change_script_len) ||
        !valid_buf(req->secret, req->secret_len) ||
        (!req->sources && req->source_count) || (!req->recipients && req->recipient_count) ||
        (!raw_tx_out && raw_tx_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (req->source_count > BENDBSV_MAX_BUILD_SOURCES ||
        req->recipient_count > BENDBSV_MAX_BUILD_RECIPIENTS ||
        req->secret_len > BENDBSV_MAX_DATA_BYTES ||
        req->change_script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;

    uint8_t meta[22];
    le(meta + 0, 4, req->version);
    le(meta + 4, 4, req->locktime);
    le(meta + 8, 4, req->sat_per_kb);
    le(meta + 12, 8, req->dust_floor);
    meta[20] = req->max_attempts;
    meta[21] = req->has_change;

    uint8_t counts[4];
    le(counts, 2, req->source_count);
    le(counts + 2, 2, req->recipient_count);

    uint8_t src_metas[BENDBSV_MAX_BUILD_SOURCES][52];
    uint8_t rcp_sats[BENDBSV_MAX_BUILD_RECIPIENTS][8];
    field fields[MAX_FIELDS];
    size_t idx = 0;
    fields[idx++] = (field){meta, sizeof meta};
    fields[idx++] = (field){req->secret, req->secret_len};
    fields[idx++] = (field){req->change_script, req->change_script_len};
    fields[idx++] = (field){counts, sizeof counts};

    for (size_t i = 0; i < req->source_count; ++i) {
        const bendbsv_funding_input *s = &req->sources[i];
        if (!valid_buf(s->locking_script, s->locking_script_len) ||
            !valid_buf(s->group_key, s->group_key_len)) return BENDBSV_BAD_ARGUMENT;
        if (s->locking_script_len > BENDBSV_MAX_DATA_BYTES ||
            s->group_key_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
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
        if (!valid_buf(r->locking_script, r->locking_script_len)) return BENDBSV_BAD_ARGUMENT;
        if (r->locking_script_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
        le(rcp_sats[i], 8, r->satoshis);
        fields[idx++] = (field){rcp_sats[i], 8};
        fields[idx++] = (field){r->locking_script, r->locking_script_len};
    }

    uint8_t tmp[BENDBSV_MAX_REPLY_BYTES];
    size_t got = 0;
    bendbsv_status st = execute_raw(worker, OP_BUILD_TX, fields, idx, (size_t)-1, tmp, sizeof tmp, &got);
    if (st != BENDBSV_OK) return st;
    if (got < 36) return BENDBSV_WORKER_PROTOCOL;
    size_t tx_len = got - 36;
    if (raw_tx_len) *raw_tx_len = tx_len;
    if (tx_len > raw_tx_cap) return BENDBSV_BUFFER_TOO_SMALL;

    meta_out->fee = read_le64(tmp + 0);
    meta_out->change = read_le64(tmp + 8);
    meta_out->input_total = read_le64(tmp + 16);
    meta_out->output_total = read_le64(tmp + 24);
    meta_out->signed_size = read_le(tmp + 32, 4);
    if (tx_len > 0) memcpy(raw_tx_out, tmp + 36, tx_len);
    return BENDBSV_OK;
}

/* --- Wave 2 (modular wallet worker: libexec/bendbsv-wallet-worker) --- */

bendbsv_status bendbsv_brc43_derive(const char *wallet_worker,
                                    uint8_t security_level,
                                    const char *protocol_name,
                                    const char *key_id,
                                    uint8_t counterparty_mode,
                                    const uint8_t *counterparty_pub,
                                    size_t counterparty_pub_len,
                                    uint8_t for_self,
                                    uint8_t want_private,
                                    const uint8_t priv[32],
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len) {
    if (!valid_worker(wallet_worker) || security_level > 2 || !protocol_name || !key_id ||
        counterparty_mode > 2 || !valid_buf(counterparty_pub, counterparty_pub_len) ||
        for_self > 1 || want_private > 1 || !priv || (!out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    size_t plen = strlen(protocol_name), klen = strlen(key_id);
    if (plen > BENDBSV_MAX_DATA_BYTES || klen > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    uint8_t meta[4] = {security_level, counterparty_mode, for_self, want_private};
    field fields[5] = {
        {meta, 4}, {priv, 32}, {(const uint8_t *)protocol_name, plen},
        {(const uint8_t *)key_id, klen}, {counterparty_pub, counterparty_pub_len}
    };
    size_t expected = want_private ? 32 : 33;
    return execute_raw(wallet_worker, OP_BRC43, fields, 5, expected, out, out_cap, out_len);
}

bendbsv_status bendbsv_brc77_sign(const char *wallet_worker,
                                  uint8_t designated,
                                  const uint8_t signer_priv[32],
                                  const uint8_t *verifier_pub,
                                  size_t verifier_pub_len,
                                  const uint8_t key_id[32],
                                  const uint8_t *message, size_t message_len,
                                  uint8_t *env_out, size_t env_cap,
                                  size_t *env_len) {
    if (!valid_worker(wallet_worker) || designated > 1 || !signer_priv ||
        !valid_buf(verifier_pub, verifier_pub_len) ||
        (designated && verifier_pub_len != 33) || (!designated && verifier_pub_len != 0) ||
        !key_id || !valid_buf(message, message_len) || (!env_out && env_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (message_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[5] = {
        {&designated, 1}, {signer_priv, 32}, {verifier_pub, verifier_pub_len},
        {key_id, 32}, {message, message_len}
    };
    return execute_raw(wallet_worker, OP_BRC77_SIGN, fields, 5, (size_t)-1, env_out, env_cap, env_len);
}

bendbsv_status bendbsv_brc77_verify(const char *wallet_worker,
                                    const uint8_t *envelope, size_t env_len,
                                    const uint8_t *message, size_t message_len,
                                    const uint8_t *recipient_priv,
                                    size_t recipient_priv_len,
                                    uint8_t signer_pub_out[33]) {
    if (!valid_worker(wallet_worker) || !valid_buf(envelope, env_len) ||
        !valid_buf(message, message_len) || !valid_buf(recipient_priv, recipient_priv_len) ||
        (recipient_priv_len != 0 && recipient_priv_len != 32) || !signer_pub_out)
        return BENDBSV_BAD_ARGUMENT;
    if (env_len > BENDBSV_MAX_DATA_BYTES || message_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[3] = {{envelope, env_len}, {message, message_len}, {recipient_priv, recipient_priv_len}};
    return execute_raw(wallet_worker, OP_BRC77_VERIFY, fields, 3, 33, signer_pub_out, 33, NULL);
}

bendbsv_status bendbsv_brc78_encrypt(const char *wallet_worker,
                                     const uint8_t sender_priv[32],
                                     const uint8_t recipient_pub[33],
                                     const uint8_t key_id[32],
                                     const uint8_t iv[32],
                                     const uint8_t *plaintext, size_t pt_len,
                                     uint8_t *env_out, size_t env_cap,
                                     size_t *env_len) {
    if (!valid_worker(wallet_worker) || !sender_priv || !recipient_pub || !key_id || !iv ||
        !valid_buf(plaintext, pt_len) || (!env_out && env_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (pt_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[5] = {
        {sender_priv, 32}, {recipient_pub, 33}, {key_id, 32}, {iv, 32}, {plaintext, pt_len}
    };
    return execute_raw(wallet_worker, OP_BRC78_ENC, fields, 5, (size_t)-1, env_out, env_cap, env_len);
}

bendbsv_status bendbsv_brc78_decrypt(const char *wallet_worker,
                                     const uint8_t *envelope, size_t env_len,
                                     const uint8_t recipient_priv[32],
                                     uint8_t sender_pub_out[33],
                                     uint8_t *pt_out, size_t pt_cap,
                                     size_t *pt_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(envelope, env_len) || !recipient_priv ||
        !sender_pub_out || (!pt_out && pt_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (env_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    uint8_t tmp[BENDBSV_MAX_REPLY_BYTES];
    size_t got = 0;
    field fields[2] = {{envelope, env_len}, {recipient_priv, 32}};
    bendbsv_status st = execute_raw(wallet_worker, OP_BRC78_DEC, fields, 2, (size_t)-1, tmp, sizeof tmp, &got);
    if (st != BENDBSV_OK) return st;
    if (got < 33) return BENDBSV_WORKER_PROTOCOL;
    size_t plen = got - 33;
    if (pt_len) *pt_len = plen;
    if (plen > pt_cap) return BENDBSV_BUFFER_TOO_SMALL;
    memcpy(sender_pub_out, tmp, 33);
    if (plen > 0) memcpy(pt_out, tmp + 33, plen);
    return BENDBSV_OK;
}

static int valid_spv_opts(const bendbsv_spv_options *o) {
    return o && o->mode <= BENDBSV_ATOMIC_BEEF && o->script_flags <= 63 &&
           o->has_anchor <= 1 && o->has_finality <= 1 &&
           (o->headers || o->header_count == 0);
}

bendbsv_status bendbsv_wallet_create_action(const char *wallet_worker,
                                            const uint8_t *state_wst1, size_t state_len,
                                            const uint8_t *ref, size_t ref_len,
                                            const uint8_t *draft_tx, size_t draft_tx_len,
                                            const uint8_t *create_payload, size_t payload_len,
                                            const uint8_t *input_beef, size_t input_beef_len,
                                            const bendbsv_spv_options *o,
                                            uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(state_wst1, state_len) ||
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
    return execute_raw(wallet_worker, OP_WALLET_CREATE, fields,
                       WALLET_CREATE_FIELDS + o->header_count, (size_t)-1,
                       out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_sign_action(const char *wallet_worker,
                                          const uint8_t *state_wst1, size_t state_len,
                                          const uint8_t *ref, size_t ref_len,
                                          const uint8_t *sign_payload, size_t payload_len,
                                          const bendbsv_spv_options *o,
                                          uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(state_wst1, state_len) ||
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
    return execute_raw(wallet_worker, OP_WALLET_SIGN, fields, 7, (size_t)-1,
                       out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_abort_action(const char *wallet_worker,
                                           const uint8_t *state_wst1, size_t state_len,
                                           const uint8_t *ref, size_t ref_len,
                                           uint8_t *next_state_out, size_t out_cap,
                                           size_t *out_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(state_wst1, state_len) ||
        !valid_buf(ref, ref_len) || (!next_state_out && out_cap > 0))
        return BENDBSV_BAD_ARGUMENT;
    if (state_len > BENDBSV_MAX_REPLY_BYTES || ref_len > BENDBSV_MAX_DATA_BYTES)
        return BENDBSV_RESOURCE_LIMIT;
    field fields[2] = {{state_wst1, state_len}, {ref, ref_len}};
    return execute_raw(wallet_worker, OP_WALLET_ABORT, fields, 2, (size_t)-1,
                       next_state_out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_internalize_action(const char *wallet_worker,
                                                 const uint8_t *state_wst1, size_t state_len,
                                                 const uint8_t *atomic_beef, size_t atomic_len,
                                                 const uint8_t wallet_priv[32],
                                                 const uint8_t *specs_payload, size_t specs_len,
                                                 const bendbsv_spv_options *o,
                                                 uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(state_wst1, state_len) ||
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
    return execute_raw(wallet_worker, OP_WALLET_INTERNALIZE, fields,
                       WALLET_INTERNALIZE_FIELDS + o->header_count, (size_t)-1,
                       out, out_cap, out_len);
}

bendbsv_status bendbsv_wallet_list_outputs(const char *wallet_worker,
                                           const uint8_t *query_payload, size_t query_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_worker(wallet_worker) || !valid_buf(query_payload, query_len) ||
        (!out && out_cap > 0)) return BENDBSV_BAD_ARGUMENT;
    if (query_len > BENDBSV_MAX_REPLY_BYTES) return BENDBSV_RESOURCE_LIMIT;
    field fields[1] = {{query_payload, query_len}};
    return execute_raw(wallet_worker, OP_WALLET_LIST_OUTPUTS, fields, 1, (size_t)-1,
                       out, out_cap, out_len);
}
