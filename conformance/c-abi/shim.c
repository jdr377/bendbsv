/* C backend internals are confined to this translation unit. */
#define main bendbsv_unused_driver_main
#include "bridge.generated.c"
#undef main
#include "bendbsv.h"

#if !defined(FID_abi_inspect)
#error Bend emitted an incompatible foreign entrypoint
#endif
#if BANGS != 0
#error This prototype requires a sequential Bend bridge
#endif

static pthread_mutex_t abi_lock = PTHREAD_MUTEX_INITIALIZER;
static u64 *abi_corpus;

static Term to_list(Env env, const uint8_t *bytes, size_t size) {
    Term list = term_pak(CID_Nil, 0);
    while (size > 0) {
        u64 at = heap_alloc(env, cls_fit(2));
        env.mem[at] = bytes[--size];
        env.mem[at + 1] = list;
        list = rfc_seal(env, term_ctr(CID_Con, at));
    }
    return list;
}

static bool from_list(Env env, Term list, uint8_t *bytes, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        if (term_tag(list) != TAG_CTR || term_aux(list) != CID_Con) {
            return false;
        }
        u64 at = term_peek(env.mem, list);
        Term value = env.mem[at];
        if (value > UINT8_MAX) {
            return false;
        }
        bytes[i] = (uint8_t)value;
        list = env.mem[at + 1];
    }
    return term_tag(list) == TAG_PAK && term_aux(list) == CID_Nil;
}

static int32_t inspect(Env env, const uint8_t *raw, size_t raw_len,
                       uint8_t txid[32], uint8_t amount[8]) {
    u64 call = task_node(env, FID_abi_inspect, TERM_HOLE, 0, 0);
    env.mem[call] = to_list(env, raw, raw_len);
    Term result = corpus_eval(env.mem, term_tsk(FID_abi_inspect, call));
    int32_t status = BENDBSV_RUNTIME_ERROR;
    uint8_t code[1], bytes[41];
    if (from_list(env, result, code, sizeof code) &&
        code[0] >= BENDBSV_BAD_BYTE && code[0] <= BENDBSV_NO_OUTPUT) {
        status = code[0];
    } else if (from_list(env, result, bytes, sizeof bytes) &&
               bytes[0] == BENDBSV_OK) {
        memcpy(txid, bytes + 1, 32);
        memcpy(amount, bytes + 33, 8);
        status = BENDBSV_OK;
    }
    term_drop(env, result);
    return status;
}

__attribute__((visibility("default")))
int32_t bendbsv_inspect_raw_tx(const uint8_t *raw, size_t raw_len,
                             uint8_t txid[32], uint8_t amount[8]) {
    if ((raw == NULL && raw_len != 0) || txid == NULL || amount == NULL) {
        return BENDBSV_BAD_ARGUMENT;
    }
    if (raw_len > BENDBSV_ABI_MAX_RAW) {
        return BENDBSV_TOO_LONG;
    }
    if (pthread_mutex_lock(&abi_lock) != 0) {
        return BENDBSV_RUNTIME_ERROR;
    }
    if (abi_corpus == NULL) {
        abi_corpus = corpus_setup(false, 1, 0);
        io_stk = pool_stack();
    }
    Env env = {abi_corpus, ALC[0]};
    int32_t status = inspect(env, raw, raw_len, txid, amount);
    pthread_mutex_unlock(&abi_lock);
    return status;
}
