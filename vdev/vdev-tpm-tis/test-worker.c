#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "tis-worker.h"

static const uint8_t command[] = {0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7b, 0, 1};
static const uint8_t response[] = {0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0, 1, 0x51};
static struct tis_worker worker;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

static int64_t now_ms(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wr(unsigned offset, uint8_t value) {
    assert(pthread_mutex_lock(&mutex) == 0);
    tis_worker_notify(&worker, tis_write(&worker.tis, offset, 1, value));
    assert(pthread_mutex_unlock(&mutex) == 0);
}

static int accept_command(int listener) {
    wr(0x18, 0x40);
    for (size_t i = 0; i < sizeof(command); i++) {
        wr(0x24, command[i]);
    }
    int64_t start = now_ms();
    wr(0x18, 0x20);
    assert(now_ms() - start < 200);
    struct pollfd poller = {.fd = listener, .events = POLLIN};
    assert(poll(&poller, 1, 1000) == 1);
    int client = accept(listener, NULL, NULL);
    assert(client >= 0);
    uint8_t observed[sizeof(command)];
    assert(recv(client, observed, sizeof(observed), MSG_WAITALL) == sizeof(observed));
    assert(memcmp(observed, command, sizeof(command)) == 0);
    return client;
}

static void check_empty(void) {
    assert(pthread_mutex_lock(&mutex) == 0);
    struct tis_device zero = {0};
    assert(memcmp(&worker.tis, &zero, sizeof(zero)) == 0);
    assert(!worker.busy && worker.backend.fd == -1);
    assert(pthread_mutex_unlock(&mutex) == 0);
}

int main(void) {
    alarm(10);
    char directory[] = "/tmp/signet-worker-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    char endpoint[sizeof(worker.backend.unix_endpoint.sun_path) + 5];
    assert(snprintf(endpoint, sizeof(endpoint), "unix:%s/backend.sock", directory) > 0);
    assert(tpm_backend_configure(&worker.backend, endpoint) == 0);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(listener >= 0);
    assert(bind(listener, (const struct sockaddr *)&worker.backend.unix_endpoint,
                sizeof(worker.backend.unix_endpoint)) == 0);
    assert(listen(listener, 4) == 0);
    assert(tis_worker_start(&worker, &mutex) == 0);
    wr(0, 2);

    /* A backend that accepts and then stalls must leave register polling runnable. */
    int client = accept_command(listener);
    int64_t start = now_ms();
    for (unsigned i = 0; i < 1000; i++) {
        assert(pthread_mutex_lock(&mutex) == 0);
        assert(worker.tis.phase == TIS_EXECUTING);
        assert((tis_read(&worker.tis, 0x18, 1) & 0x10) == 0);
        assert(pthread_mutex_unlock(&mutex) == 0);
    }
    assert(now_ms() - start < 200);
    start = now_ms();
    assert(tis_worker_reset(&worker) == 0);
    assert(now_ms() - start < 500);
    check_empty();
    uint8_t byte;
    assert(read(client, &byte, 1) == 0);
    close(client);

    /* READY aborts without waiting, and a fresh command cannot receive the stale result. */
    wr(0, 2);
    client = accept_command(listener);
    start = now_ms();
    wr(0x18, 0xc0);
    assert(now_ms() - start < 200);
    int next_client = accept_command(listener);
    assert(read(client, &byte, 1) == 0);
    close(client);
    assert(write(next_client, response, sizeof(response)) == sizeof(response));
    start = now_ms();
    for (;;) {
        assert(pthread_mutex_lock(&mutex) == 0);
        bool complete = worker.tis.phase == TIS_RESPONSE;
        if (complete) {
            assert(worker.tis.rsp_len == sizeof(response));
            assert(memcmp(worker.tis.response, response, sizeof(response)) == 0);
        }
        assert(pthread_mutex_unlock(&mutex) == 0);
        if (complete) {
            break;
        }
        assert(now_ms() - start < 1000);
        struct timespec pause = {.tv_nsec = 1000000};
        assert(nanosleep(&pause, NULL) == 0);
    }
    close(next_client);

    client = accept_command(listener);
    start = now_ms();
    assert(tis_worker_stop(&worker) == 0);
    assert(now_ms() - start < 500);
    check_empty();
    assert(read(client, &byte, 1) == 0);
    close(client);
    close(listener);
    assert(unlink(endpoint + 5) == 0);
    assert(rmdir(directory) == 0);
    assert(pthread_mutex_destroy(&mutex) == 0);
    puts("Worker polling, abort, reset and teardown checks passed");
    return 0;
}
