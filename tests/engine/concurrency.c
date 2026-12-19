/* Isolated supplemental stress case; does not alter the 17 regression cases.
 * One detection context is owned by the calling thread; only cleanup runs in
 * the second thread. Synthetic time stays within the active action lifetime. */
#include <pthread.h>

typedef struct RF2257Phase3Worker_ {
    pthread_barrier_t barrier;
    uint32_t removed;
} RF2257Phase3Worker;

static void *RF2257Phase3Cleanup(void *arg)
{
    RF2257Phase3Worker *worker = arg;
    pthread_barrier_wait(&worker->barrier);
    for (uint32_t i = 0; i < 64; i++)
        worker->removed += ThresholdsExpire(SCTIME_FROM_SECS(1016));
    return NULL;
}

static int SCThresholdConfTestPhase3ConcurrentExpiry(void)
{
    int ok = 0;
    bool barrier_initialized = false;
    RF2257Fixture f = { 0 };
    RF2257Phase3Worker worker = { 0 };
    pthread_t thread;
    const char *source = "198.51.100.1";
    const char *config = "rate_filter gen_id 1, sig_id 1000004, track by_src, count 10, "
                         "seconds 15, new_action drop, timeout 300\n";
    RF2257_REQUIRE(RF2257Init(&f, config, TYPE_RATE, TRACK_SRC, 10, 15, 300));
    for (uint32_t i = 0; i < 11; i++)
        RF2257_REQUIRE(RF2257Event(&f, source, 1000 + i, 0, i == 10, true));
    RF2257_REQUIRE(pthread_barrier_init(&worker.barrier, NULL, 2) == 0);
    barrier_initialized = true;
    RF2257_REQUIRE(pthread_create(&thread, NULL, RF2257Phase3Cleanup, &worker) == 0);
    pthread_barrier_wait(&worker.barrier);
    /* Always join before fixture teardown, including when an event fails. */
    int events_ok = 1;
    for (uint32_t i = 0; i < 256; i++) {
        if (!RF2257Event(&f, source, 1016, 1000 + i, true, true)) {
            events_ok = 0;
            break;
        }
    }
    const int join_result = pthread_join(thread, NULL);
    /* A join error makes fixture teardown unsafe; fail the isolated process. */
    if (join_result != 0)
        abort();
    printf("\nRF2257 phase3 cleanup_sweeps=64 removed=%u events_ok=%d\n",
            worker.removed, events_ok);
    RF2257_REQUIRE(worker.removed == 0 && events_ok);
    RF2257_REQUIRE(RF2257Event(&f, source, 1016, 2000, true, true));
    ok = 1;
end:
    if (barrier_initialized)
        pthread_barrier_destroy(&worker.barrier);
    RF2257Destroy(&f);
    return ok;
}
