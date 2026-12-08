#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int read_exact(uint8_t *buf, size_t len) {
    return fread(buf, 1, len, stdin) == len;
}

static uint32_t rd_le(const uint8_t *p, size_t n) {
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= ((uint32_t)p[i]) << (8 * i);
    return v;
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "--session") != 0) return 1;
    const char *name = strrchr(argv[0], '/');
    name = name ? name + 1 : argv[0];

    uint8_t head[8];
    if (!read_exact(head, 8)) return 1;
    uint32_t count = rd_le(head + 6, 2);
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t lb[4];
        if (!read_exact(lb, 4)) return 1;
        uint32_t len = rd_le(lb, 4);
        uint8_t sink[256];
        while (len > 0) {
            size_t chunk = len < sizeof sink ? len : sizeof sink;
            if (!read_exact(sink, chunk)) return 1;
            len -= (uint32_t)chunk;
        }
    }

    if (!strcmp(name, "session-abnormal")) {
        raise(SIGKILL);
        return 1;
    }
    if (!strcmp(name, "session-deadline")) {
        for (;;) pause();
    }
    uint8_t reply[48] = {'B', 'S', 'V', 1, 1, 0, 40, 0};
    size_t size = 48;
    if (!strcmp(name, "session-truncated")) size = 5;
    if (!strcmp(name, "session-bad-abi")) reply[3] = 2;
    if (!strcmp(name, "session-bad-length")) { reply[6] = 39; size = 47; }
    if (!strcmp(name, "session-oversize-len")) { reply[6] = 0xff; reply[7] = 0xff; size = 8; } /* 65535 > BENDBSV_MAX_REPLY_BYTES */
    if (fwrite(reply, 1, size, stdout) != size || fflush(stdout) != 0) return 1;
    return 0;
}
