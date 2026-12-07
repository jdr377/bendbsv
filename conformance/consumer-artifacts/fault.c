#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 1) return 1;
    const char *name = strrchr(argv[0], '/');
    name = name ? name + 1 : argv[0];
    while (getchar() != EOF) {}
    if (!strcmp(name, "abnormal")) {
        raise(SIGKILL);
        return 1;
    }
    if (!strcmp(name, "deadline")) {
        for (;;) pause();
    }
    uint8_t reply[49] = {'B', 'S', 'V', 1, 1, 0, 40, 0};
    size_t size = 48;
    if (!strcmp(name, "truncated")) size = 7;
    if (!strcmp(name, "bad-abi")) reply[3] = 2;
    if (!strcmp(name, "bad-length")) reply[6] = 39;
    if (!strcmp(name, "trailing")) size = 49;
    if (fwrite(reply, 1, size, stdout) != size || fflush(stdout) != 0) return 1;
    return strcmp(name, "false-success") == 0 ? 1 : 0;
}
