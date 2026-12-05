#ifndef SIGNET_TIS_WORKER_H
#define SIGNET_TIS_WORKER_H

#include <pthread.h>
#include "backend.h"
#include "tis-device.h"

struct tis_worker {
    struct tis_device tis;
    struct tpm_backend backend;
    pthread_mutex_t *mutex;
    pthread_cond_t condition;
    pthread_t thread;
    int cancel_pipe[2];
    unsigned generation;
    bool busy;
    bool stopping;
};

int tis_worker_start(struct tis_worker *worker, pthread_mutex_t *mutex);
/* Register accesses and notifications use the caller-held mutex. */
void tis_worker_notify(struct tis_worker *worker, enum tis_action action);
int tis_worker_reset(struct tis_worker *worker);
int tis_worker_stop(struct tis_worker *worker);

#endif
