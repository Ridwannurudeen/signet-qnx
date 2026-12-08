#include "backend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TPM_HEADER_LEN 10
/* The guest devc-tpm driver waits up to TPM_COMMAND_TIMEOUT_MS (25000 ms) for a
 * reply; keep the backend bound just above it so a wedged backend is not charged
 * to an abandoned guest command. */
#define COMMAND_TIMEOUT_MS 30000
#define CONNECT_TIMEOUT_MS 5000

_Static_assert(COMMAND_TIMEOUT_MS == 30000, "COMMAND_TIMEOUT_MS must be 30000");

int tpm_backend_configure(struct tpm_backend *backend, const char *text) {
    struct tpm_backend parsed = {.fd = -1};
    if (text != NULL && strncmp(text, "unix:", 5) == 0) {
        const char *path = text + 5;
        if (*path != '/' || strlen(path) >= sizeof(parsed.unix_endpoint.sun_path)) {
            return EINVAL;
        }
        parsed.unix_endpoint.sun_family = AF_UNIX;
        strcpy(parsed.unix_endpoint.sun_path, path);
#ifdef __QNXNTO__
        parsed.unix_endpoint.sun_len = sizeof(parsed.unix_endpoint);
#endif
    } else {
        int err = tpm_backend_parse(text, &parsed.endpoint);
        if (err != 0) {
            return err;
        }
    }
    *backend = parsed;
    return 0;
}

void tpm_backend_close(struct tpm_backend *backend) {
    if (backend->fd >= 0) {
        close(backend->fd);
        backend->fd = -1;
    }
}

int tpm_backend_parse(const char *text, struct sockaddr_in *endpoint) {
    if (text == NULL) {
        return EINVAL;
    }
    const char *colon = strchr(text, ':');
    char address[INET_ADDRSTRLEN];
    if (colon == NULL || colon == text || (size_t)(colon - text) >= sizeof(address)) {
        return EINVAL;
    }
    size_t len = (size_t)(colon - text);
    memcpy(address, text, len);
    address[len] = '\0';
    struct sockaddr_in parsed = {.sin_family = AF_INET};
#ifdef __QNXNTO__
    parsed.sin_len = sizeof(parsed);
#endif
    if (inet_pton(AF_INET, address, &parsed.sin_addr) != 1) {
        return EINVAL;
    }
    unsigned port = 0;
    for (const char *p = colon + 1; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return EINVAL;
        }
        unsigned digit = (unsigned)(*p - '0');
        if (port > (UINT16_MAX - digit) / 10) {
            return EINVAL;
        }
        port = port * 10 + digit;
    }
    if (port == 0) {
        return EINVAL;
    }
    parsed.sin_port = htons((uint16_t)port);
    *endpoint = parsed;
    return 0;
}

static uint32_t frame_size(const uint8_t *header) {
    return (uint32_t)header[2] << 24 | (uint32_t)header[3] << 16 |
           (uint32_t)header[4] << 8 | header[5];
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_socket(int fd, short events, int64_t deadline, int cancel_fd) {
    struct pollfd pfd[2] = {{.fd = fd, .events = events}, {.fd = cancel_fd, .events = POLLIN}};
    for (;;) {
        int64_t now = monotonic_ms();
        if (now < 0) {
            return errno;
        }
        if (now >= deadline) {
            return ETIMEDOUT;
        }
        int n = poll(pfd, cancel_fd < 0 ? 1 : 2, (int)(deadline - now));
        if (n > 0) {
            if (pfd[1].revents != 0) {
                return ECANCELED;
            }
            return pfd[0].revents & POLLNVAL ? EBADF : 0;
        }
        if (n == 0) {
            return ETIMEDOUT;
        }
        if (errno != EINTR) {
            return errno;
        }
    }
}

static int connect_backend(struct tpm_backend *backend, int64_t deadline, int cancel_fd) {
    int family = backend->unix_endpoint.sun_family == AF_UNIX ? AF_UNIX : AF_INET;
    const struct sockaddr *endpoint = family == AF_UNIX
        ? (const struct sockaddr *)&backend->unix_endpoint : (const struct sockaddr *)&backend->endpoint;
    socklen_t length = family == AF_UNIX ? sizeof(backend->unix_endpoint) : sizeof(backend->endpoint);
    backend->fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (backend->fd < 0) {
        return errno;
    }
    if (connect(backend->fd, endpoint, length) == 0) {
        return 0;
    }
    if (errno != EINPROGRESS && errno != EINTR) {
        return errno;
    }
    int err = wait_socket(backend->fd, POLLOUT, deadline, cancel_fd);
    if (err != 0) {
        return err;
    }
    socklen_t size = sizeof(err);
    if (getsockopt(backend->fd, SOL_SOCKET, SO_ERROR, &err, &size) == -1) {
        return errno;
    }
    return err;
}

static int transfer(int fd, const uint8_t *src, uint8_t *dst, size_t len, int64_t deadline, int cancel_fd) {
    size_t done = 0;
    while (done < len) {
        int err = wait_socket(fd, src != NULL ? POLLOUT : POLLIN, deadline, cancel_fd);
        if (err != 0) {
            return err;
        }
        ssize_t n = src != NULL ? send(fd, src + done, len - done, MSG_NOSIGNAL)
                                : recv(fd, dst + done, len - done, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            return ECONNRESET;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            return errno;
        }
    }
    return 0;
}

int tpm_backend_exchange_cancel(struct tpm_backend *backend, const uint8_t *cmd, size_t cmd_len,
                                uint8_t *rsp, size_t rsp_max, size_t *rsp_len, int cancel_fd) {
    *rsp_len = 0;
    if (cmd_len < TPM_HEADER_LEN || frame_size(cmd) != cmd_len || cmd[0] != 0x80 ||
        (cmd[1] != 1 && cmd[1] != 2) || rsp_max < TPM_HEADER_LEN) {
        return EINVAL;
    }
    /* The command and response may use the same FIFO storage. */
    uint8_t request_tag = cmd[1];
    int64_t start = monotonic_ms();
    if (start < 0) {
        return errno;
    }
    int64_t deadline = start + COMMAND_TIMEOUT_MS;
    int err = backend->fd < 0 ? connect_backend(backend, start + CONNECT_TIMEOUT_MS, cancel_fd) : 0;
    if (err == 0) {
        err = transfer(backend->fd, cmd, NULL, cmd_len, deadline, cancel_fd);
    }
    if (err == 0) {
        err = transfer(backend->fd, NULL, rsp, TPM_HEADER_LEN, deadline, cancel_fd);
    }
    if (err == 0) {
        size_t size = frame_size(rsp);
        int tpm_error = (rsp[6] | rsp[7] | rsp[8] | rsp[9]) != 0;
        if (size < TPM_HEADER_LEN || size > rsp_max || rsp[0] != 0x80 ||
            (tpm_error ? (rsp[1] != 1 || size != TPM_HEADER_LEN) : rsp[1] != request_tag)) {
            err = EPROTO;
        } else {
            err = transfer(backend->fd, NULL, rsp + TPM_HEADER_LEN, size - TPM_HEADER_LEN, deadline, cancel_fd);
            if (err == 0) {
                *rsp_len = size;
                return 0;
            }
        }
    }
    /* A failed read may follow an executed command. Never resend it. */
    tpm_backend_close(backend);
    return err;
}

int tpm_backend_exchange(struct tpm_backend *backend, const uint8_t *cmd, size_t cmd_len,
                         uint8_t *rsp, size_t rsp_max, size_t *rsp_len) {
    return tpm_backend_exchange_cancel(backend, cmd, cmd_len, rsp, rsp_max, rsp_len, -1);
}
