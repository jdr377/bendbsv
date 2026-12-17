# Historical W12 crash test (pre-0006, preserved)

`test_receive_crash.mjs` and `receive_crash_child.mjs` are byte copies of the
W14-series versions (sha256 `83a3dc52...` and `5d18fe05...`). They pin the
two-write window on the pre-0006 series:

    v2 -> v3 (credit+seen durable, status pruned) -> v4 (active) -> v4

Run them against an archive staged from series 0001-0005 only (no 0006):

    python3 -B conformance/core-wave-15/A/stage.py <dest> <build> <manifest>
    cp historical/*.mjs <dest>/test/
    (cd <dest> && node test/test_receive_crash.mjs)   # RECEIVE_CRASH_OK

On the 0006 tree the second-write barrier is unreachable; the in-tree test is
adapted to the single save there.
