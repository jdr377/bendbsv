#define _POSIX_C_SOURCE 200809L
#include <bendbsv.h>

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

typedef struct {
    const char *id;
    const uint8_t *bytes;
    size_t length;
    const bendbsv_receipt_options *options;
} demo_case;

#include "cases.h"

#define REQUIRE(condition) do { \
    if (!(condition)) { fprintf(stderr, "consumer check failed at line %d\n", __LINE__); return 1; } \
} while (0)

static void hex(const uint8_t *bytes, size_t size) {
    for (size_t i = 0; i < size; ++i) printf("%02x", (unsigned)bytes[i]);
}

static int report(const char *id, bendbsv_status status, const bendbsv_result *result) {
    bendbsv_result sentinel;
    memset(&sentinel, 0xa5, sizeof sentinel);
    printf("%s %d", id, (int)status);
    if (status == BENDBSV_OK) {
        putchar(' ');
        hex(result->txid, sizeof result->txid);
        putchar(' ');
        hex(result->amount_le, sizeof result->amount_le);
    } else if (memcmp(result, &sentinel, sizeof sentinel) != 0) {
        return 1;
    }
    putchar('\n');
    return 0;
}

static int check_cases(const char *worker) {
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        const demo_case *entry = &cases[i];
        bendbsv_result result;
        memset(&result, 0xa5, sizeof result);
        bendbsv_status status = entry->options
            ? bendbsv_verify_receipt(worker, entry->bytes, entry->length, entry->options, &result)
            : bendbsv_inspect_raw_tx(worker, entry->bytes, entry->length, &result);
        REQUIRE(report(entry->id, status, &result) == 0);
    }
    return 0;
}

typedef struct {
    const char *worker;
    const bendbsv_result *expected;
    int failed;
} repeat_call;

static void *repeat(void *context) {
    repeat_call *state = context;
    for (int i = 0; i < 8; ++i) {
        bendbsv_result result;
        bendbsv_status status = bendbsv_inspect_raw_tx(state->worker, cases[0].bytes, cases[0].length, &result);
        if (status != BENDBSV_OK || memcmp(&result, state->expected, sizeof result) != 0)
            state->failed = 1;
    }
    return NULL;
}

static int open_count(void) {
    DIR *dir = opendir("/proc/self/fd");
    if (dir == NULL) return -1;
    int count = 0;
    while (readdir(dir)) ++count;
    if (closedir(dir) != 0) return -1;
    return count;
}

static void custom_handler(int signo) { (void)signo; }

static int check_faults(const char *worker, char **paths) {
    const bendbsv_status expected_faults[] = {
        BENDBSV_WORKER_START_FAILED, BENDBSV_WORKER_FAILED, BENDBSV_WORKER_PROTOCOL,
        BENDBSV_WORKER_PROTOCOL, BENDBSV_WORKER_PROTOCOL, BENDBSV_WORKER_PROTOCOL,
        BENDBSV_WORKER_FAILED, BENDBSV_WORKER_DEADLINE,
    };
    const int signals[] = {SIGSEGV, SIGBUS, SIGPIPE};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i) {
        struct sigaction action = {.sa_handler = custom_handler};
        sigemptyset(&action.sa_mask);
        REQUIRE(sigaction(signals[i], &action, NULL) == 0);
    }
    int initial_fds = open_count();
    REQUIRE(initial_fds > 0);
    bendbsv_result good;
    REQUIRE(bendbsv_inspect_raw_tx(worker, cases[0].bytes, cases[0].length, &good) == BENDBSV_OK);
    for (size_t i = 0; i < sizeof expected_faults / sizeof expected_faults[0]; ++i) {
        bendbsv_result result;
        memset(&result, 0xa5, sizeof result);
        bendbsv_status status = bendbsv_inspect_raw_tx(paths[i], cases[0].bytes, cases[0].length, &result);
        bendbsv_result sentinel;
        memset(&sentinel, 0xa5, sizeof sentinel);
        REQUIRE(status == expected_faults[i]);
        REQUIRE(memcmp(&result, &sentinel, sizeof result) == 0);
        REQUIRE(bendbsv_inspect_raw_tx(worker, cases[0].bytes, cases[0].length, &result) == BENDBSV_OK);
        REQUIRE(memcmp(&result, &good, sizeof result) == 0);
    }

    pthread_t threads[2];
    repeat_call runs[2] = {{worker, &good, 0}, {worker, &good, 0}};
    for (int i = 0; i < 2; ++i) REQUIRE(pthread_create(&threads[i], NULL, repeat, &runs[i]) == 0);
    for (int i = 0; i < 2; ++i) {
        REQUIRE(pthread_join(threads[i], NULL) == 0);
        REQUIRE(runs[i].failed == 0);
    }
    REQUIRE(open_count() == initial_fds);
    REQUIRE(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i) {
        struct sigaction after;
        REQUIRE(sigaction(signals[i], NULL, &after) == 0);
        REQUIRE(after.sa_handler == custom_handler);
    }
    puts("external C fault controls: 8/8, recovery after each, 16 concurrent calls, no leaked children or descriptors");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2) return check_cases(argv[1]);
    if (argc == 11 && strcmp(argv[1], "--faults") == 0) return check_faults(argv[2], argv + 3);
    return 2;
}
