#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tis-worker.h"

static void cancel_exchange(struct tis_worker *worker) {
    uint8_t byte = 1;
    ssize_t n;
    do {
        n = write(worker->cancel_pipe[1], &byte, sizeof(byte));
    } while (n < 0 && errno == EINTR);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        abort();
    }
}

static void *run(void *arg) {
    struct tis_worker *worker = arg;
    uint8_t command[TPM_BUFSIZE];
    uint8_t response[TPM_BUFSIZE];
    if (pthread_mutex_lock(worker->mutex) != 0) {
        abort();
    }
    for (;;) {
        while (!worker->stopping && worker->tis.phase != TIS_EXECUTING) {
            if (pthread_cond_wait(&worker->condition, worker->mutex) != 0) {
                abort();
            }
        }
        if (worker->stopping) {
            break;
        }
        uint8_t discarded[64];
        ssize_t n;
        do {
            n = read(worker->cancel_pipe[0], discarded, sizeof(discarded));
        } while (n > 0 || (n < 0 && errno == EINTR));
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            abort();
        }
        unsigned generation = worker->generation;
        size_t command_size = worker->tis.cmd_len;
        memcpy(command, worker->tis.command, command_size);
        worker->busy = true;
        if (pthread_mutex_unlock(worker->mutex) != 0) {
            abort();
        }
        size_t response_size = 0;
        int err = tpm_backend_exchange_cancel(&worker->backend, command, command_size,
                                              response, sizeof(response), &response_size,
                                              worker->cancel_pipe[0]);
        /* Only the worker owns the socket, including close on reset or cancellation. */
        tpm_backend_close(&worker->backend);
        tis_wipe(command, sizeof(command));
        if (pthread_mutex_lock(worker->mutex) != 0) {
            abort();
        }
        if (worker->generation == generation && !worker->stopping) {
            tis_complete(&worker->tis, response, response_size, err);
        }
        tis_wipe(response, sizeof(response));
        worker->busy = false;
        if (pthread_cond_broadcast(&worker->condition) != 0) {
            abort();
        }
    }
    if (pthread_mutex_unlock(worker->mutex) != 0) {
        abort();
    }
    tis_wipe(command, sizeof(command));
    tis_wipe(response, sizeof(response));
    return NULL;
}

int tis_worker_start(struct tis_worker *worker, pthread_mutex_t *mutex) {
    worker->mutex = mutex;
    worker->cancel_pipe[0] = -1;
    worker->cancel_pipe[1] = -1;
    int err = pthread_cond_init(&worker->condition, NULL);
    if (err != 0) {
        return err;
    }
    if (pipe(worker->cancel_pipe) != 0) {
        err = errno;
    } else {
        for (unsigned i = 0; i < 2; i++) {
            if (fcntl(worker->cancel_pipe[i], F_SETFL, O_NONBLOCK) < 0 ||
                fcntl(worker->cancel_pipe[i], F_SETFD, FD_CLOEXEC) < 0) {
                err = errno;
                break;
            }
        }
        if (err == 0) {
            err = pthread_create(&worker->thread, NULL, run, worker);
        }
        if (err != 0) {
            close(worker->cancel_pipe[0]);
            close(worker->cancel_pipe[1]);
        }
    }
    if (err != 0) {
        pthread_cond_destroy(&worker->condition);
    }
    return err;
}

void tis_worker_notify(struct tis_worker *worker, enum tis_action action) {
    if (action == TIS_ABORT) {
        worker->generation++;
        cancel_exchange(worker);
    }
    if (action != TIS_NO_ACTION && pthread_cond_signal(&worker->condition) != 0) {
        abort();
    }
}

int tis_worker_reset(struct tis_worker *worker) {
    int err = pthread_mutex_lock(worker->mutex);
    if (err != 0) {
        return err;
    }
    tis_reset(&worker->tis);
    tis_worker_notify(worker, TIS_ABORT);
    while (worker->busy && err == 0) {
        /* Lifecycle reset waits for cancellation with the mutex released. */
        err = pthread_cond_wait(&worker->condition, worker->mutex);
    }
    int unlock_err = pthread_mutex_unlock(worker->mutex);
    return err != 0 ? err : unlock_err;
}

int tis_worker_stop(struct tis_worker *worker) {
    int err = pthread_mutex_lock(worker->mutex);
    if (err != 0) {
        return err;
    }
    worker->stopping = true;
    tis_reset(&worker->tis);
    tis_worker_notify(worker, TIS_ABORT);
    err = pthread_mutex_unlock(worker->mutex);
    if (err != 0) {
        return err;
    }
    err = pthread_join(worker->thread, NULL);
    if (err != 0) {
        return err;
    }
    tpm_backend_close(&worker->backend);
    close(worker->cancel_pipe[0]);
    close(worker->cancel_pipe[1]);
    worker->cancel_pipe[0] = -1;
    worker->cancel_pipe[1] = -1;
    return pthread_cond_destroy(&worker->condition);
}
