#include "bendbsv.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    static const uint8_t raw[] = {1,0,0,0,1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 1,50,0,0,0,0,0,0,0,2,118,172,0,0,0,0};
    const char *w = argc > 1 ? argv[1] : "bendbsv-worker";
    uint8_t frame[256]; size_t flen = 0;
    bendbsv_status st = bendbsv_tx_frame_encode_raw(w, raw, sizeof raw, frame, sizeof frame, &flen);
    printf("encode status=%d len=%zu magic=%02x%02x%02x%02x\n", (int)st, flen, frame[0], frame[1], frame[2], frame[3]);
    uint8_t dec[512]; size_t dlen = 0;
    st = bendbsv_tx_frame_decode_exact(w, frame, flen, dec, sizeof dec, &dlen);
    printf("decode status=%d dlen=%zu txid0=%02x payloadMatch=%d\n", (int)st, dlen, dec[0],
           (int)(dlen == 40 + sizeof raw && memcmp(dec + 40, raw, sizeof raw) == 0));
    uint8_t bad[256]; memcpy(bad, frame, flen); bad[0] = 0;
    st = bendbsv_tx_frame_decode_exact(w, bad, flen, dec, sizeof dec, &dlen);
    printf("badmagic status=%d (expect %d FRAME_BAD_MAGIC)\n", (int)st, (int)BENDBSV_FRAME_BAD_MAGIC);
    return 0;
}
