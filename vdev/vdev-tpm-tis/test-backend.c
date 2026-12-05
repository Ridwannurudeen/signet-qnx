#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "backend.h"

static const uint8_t command[] = {0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7b, 0, 1};
static const uint8_t response[] = {0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0, 1, 0x51};

static void check_parser(void) {
    struct sockaddr_in endpoint;
    assert(tpm_backend_parse("10.0.2.2:23250", &endpoint) == 0);
    assert(endpoint.sin_family == AF_INET && ntohl(endpoint.sin_addr.s_addr) == 0x0a000202);
    assert(ntohs(endpoint.sin_port) == 23250);
    assert(tpm_backend_parse("127.0.0.1:65535", &endpoint) == 0);
    assert(ntohs(endpoint.sin_port) == 65535);
    const char *invalid[] = {
        NULL, "", "localhost:1", "127.0.0:1", "0.0.0.256:1", "127.0.0.1",
        "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:+1",
        "127.0.0.1:4294967297",
        "127.0.0.1: 1", "127.0.0.1:1x", "127.0.0.1:1:2",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert(tpm_backend_parse(invalid[i], &endpoint) == EINVAL);
        assert(ntohs(endpoint.sin_port) == 65535);
    }
    struct tpm_backend backend;
    assert(tpm_backend_configure(&backend, "unix:/tmp/signet-backend.sock") == 0);
    assert(backend.fd == -1 && backend.unix_endpoint.sun_family == AF_UNIX);
    assert(strcmp(backend.unix_endpoint.sun_path, "/tmp/signet-backend.sock") == 0);
    struct tpm_backend saved = backend;
    assert(tpm_backend_configure(&backend, "unix:relative") == EINVAL);
    assert(memcmp(&backend, &saved, sizeof(saved)) == 0);
    assert(tpm_backend_configure(&backend, "unix:") == EINVAL);
    char oversized[sizeof(backend.unix_endpoint.sun_path) + 6];
    memset(oversized, 'x', sizeof(oversized));
    memcpy(oversized, "unix:/", 6);
    oversized[sizeof(oversized) - 1] = '\0';
    assert(tpm_backend_configure(&backend, oversized) == EINVAL);
    assert(tpm_backend_configure(&backend, "127.0.0.1:23250") == 0);
    assert(backend.fd == -1 && backend.unix_endpoint.sun_family == 0);
    assert(ntohs(backend.endpoint.sin_port) == 23250);
}

static void check_cancel(void) {
    int pair[2], cancellation[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    assert(pipe(cancellation) == 0);
    assert(write(cancellation[1], "x", 1) == 1);
    struct tpm_backend backend = {.fd = pair[0]};
    uint8_t buf[sizeof(response)];
    size_t len = sizeof(buf);
    assert(tpm_backend_exchange_cancel(&backend, command, sizeof(command), buf, sizeof(buf),
                                       &len, cancellation[0]) == ECANCELED);
    assert(len == 0 && backend.fd == -1);
    assert(read(pair[1], buf, sizeof(buf)) == 0);
    tpm_backend_close(&backend);
    close(pair[1]);
    close(cancellation[0]);
    close(cancellation[1]);
}

static void check_failure(uint8_t tag, uint8_t size, uint8_t rc, size_t sent, int expected) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    struct tpm_backend backend = {.fd = pair[0]};
    uint8_t frame[sizeof(response)];
    memcpy(frame, response, sizeof(frame));
    frame[1] = tag;
    frame[5] = size;
    frame[9] = rc;
    assert(write(pair[1], frame, sent) == (ssize_t)sent);
    assert(shutdown(pair[1], SHUT_WR) == 0);

    uint8_t buf[sizeof(response)];
    size_t len = sizeof(buf);
    assert(tpm_backend_exchange(&backend, command, sizeof(command), buf, sizeof(buf), &len) == expected);
    assert(len == 0 && backend.fd == -1);
    assert(recv(pair[1], buf, sizeof(command), MSG_WAITALL) == (ssize_t)sizeof(command));
    assert(memcmp(command, buf, sizeof(command)) == 0);
    assert(read(pair[1], buf, 1) == 0);
    close(pair[1]);
}

static void check_short_reads(void) {
    /* Local datagram records force short recv() results at known byte boundaries. */
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    struct tpm_backend backend = {.fd = pair[0]};
    assert(write(pair[1], response, 3) == 3);
    assert(write(pair[1], response + 3, 7) == 7);
    assert(write(pair[1], response + 10, 1) == 1);
    assert(write(pair[1], response + 11, 2) == 2);
    uint8_t buf[sizeof(response)];
    memcpy(buf, command, sizeof(command));
    size_t len = 0;
    assert(tpm_backend_exchange(&backend, buf, sizeof(command), buf, sizeof(buf), &len) == 0);
    assert(len == sizeof(response) && memcmp(buf, response, len) == 0);
    assert(read(pair[1], buf, sizeof(buf)) == (ssize_t)sizeof(command));
    assert(memcmp(buf, command, sizeof(command)) == 0);
    close(pair[0]);
    close(pair[1]);
}

int main(void) {
    check_parser();
    check_cancel();
    check_failure(1, 13, 0, 5, ECONNRESET);
    check_failure(1, 13, 0, 11, ECONNRESET);
    check_failure(1, 9, 0, 10, EPROTO);
    check_failure(1, 14, 0, 10, EPROTO);
    check_failure(3, 10, 0, 10, EPROTO);
    check_failure(2, 10, 0, 10, EPROTO);
    check_failure(2, 10, 1, 10, EPROTO);
    check_failure(1, 13, 1, 10, EPROTO);
    check_short_reads();
    puts("Backend parsing and framing checks passed");
    return 0;
}
