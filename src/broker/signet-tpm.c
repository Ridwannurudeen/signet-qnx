#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>

#include "../measure/signet-broker.h"

#define TOOL_TIMEOUT 30
#define GATE_TIMEOUT 60
#define REAP_TIMEOUT 2

static volatile sig_atomic_t cancelled;

static void cancel_tool(int signal) {
    cancelled = signal;
}

static void reap_terminated(pid_t child, const char *tool) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        fprintf(stderr, "signet-tpm: %s: termination clock: %s\n", tool, strerror(errno));
        return;
    }
    for (;;) {
        pid_t waited = waitpid(child, NULL, WNOHANG);
        if (waited == child || (waited == -1 && errno == ECHILD)) {
            return;
        }
        if (waited == -1 && errno != EINTR) {
            fprintf(stderr, "signet-tpm: %s: termination wait: %s\n", tool, strerror(errno));
            return;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            fprintf(stderr, "signet-tpm: %s: termination clock: %s\n", tool, strerror(errno));
            return;
        }
        if (now.tv_sec - start.tv_sec > REAP_TIMEOUT ||
            (now.tv_sec - start.tv_sec == REAP_TIMEOUT && now.tv_nsec >= start.tv_nsec)) {
            fprintf(stderr, "signet-tpm: %s: termination wait expired; failing closed\n", tool);
            return;
        }
        struct timespec delay = {.tv_nsec = 10000000};
        nanosleep(&delay, NULL);
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--commit-generation") == 0) {
        if (argc != 3 || (strcmp(argv[2], "a") != 0 && strcmp(argv[2], "b") != 0)) {
            fprintf(stderr, "usage: signet-tpm --commit-generation a|b\n");
            return 2;
        }
        const char *pending = "/data/signet/active.new";
        const char *active = "/data/signet/active";
        if (unlink(pending) != 0 && errno != ENOENT) {
            perror("signet-tpm: remove pending generation");
            return 1;
        }
        if (symlink(argv[2], pending) != 0) {
            perror("signet-tpm: stage generation");
            return 1;
        }
        if (rename(pending, active) != 0) {
            perror("signet-tpm: commit generation");
            if (unlink(pending) != 0) {
                perror("signet-tpm: remove failed generation");
            }
            return 1;
        }
        return 0;
    }
    int restart = argc > 1 && strcmp(argv[1], "--restart-broker") == 0;
    int gate_deadline = argc > 1 && strcmp(argv[1], "--gate-deadline") == 0;
    if (argc < 2 || ((restart || gate_deadline) && argc != 2)) {
        fprintf(stderr, "usage: signet-tpm tool [args] | --restart-broker | --gate-deadline\n");
        return 2;
    }
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        fprintf(stderr, "signet-tpm: %s: clock: %s\n", argv[1], strerror(errno));
        return 1;
    }
    uint64_t start_ms = (uint64_t)start.tv_sec * 1000 + (uint64_t)start.tv_nsec / 1000000;
    if (gate_deadline) {
        printf("%" PRIu64 "\n", start_ms + GATE_TIMEOUT * 1000);
        return 0;
    }
    uint64_t deadline = start_ms + TOOL_TIMEOUT * 1000;
    const char *shared_deadline = getenv("SIGNET_TPM_DEADLINE");
    if (shared_deadline != NULL) {
        const char *p = shared_deadline;
        while (*p >= '0' && *p <= '9') {
            p++;
        }
        errno = 0;
        unsigned long long value = strtoull(shared_deadline, NULL, 10);
        if (*shared_deadline == '\0' || *p != '\0' || errno == ERANGE) {
            fprintf(stderr, "signet-tpm: invalid gate deadline\n");
            return 2;
        }
        if (value < deadline) {
            deadline = value;
        }
    }
    if (deadline <= start_ms) {
        fprintf(stderr, "signet-tpm: %s: gate deadline expired; tool not started\n", argv[1]);
        return 124;
    }
    const char *config = getenv("TPM2TOOLS_TCTI");
    if (config == NULL) {
        config = SIGNET_DEVICE_TCTI;
        if (setenv("TPM2TOOLS_TCTI", config, 1) != 0) {
            perror("signet-tpm: TCTI environment");
            return 1;
        }
    }
    int result = 1;
    const int signals[] = {SIGTERM, SIGHUP, SIGINT};
    sigset_t cancellation, original_mask;
    sigemptyset(&cancellation);
    struct sigaction action = {.sa_handler = cancel_tool};
    sigemptyset(&action.sa_mask);
    for (unsigned i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        sigaddset(&cancellation, signals[i]);
        if (sigaction(signals[i], &action, NULL) != 0) {
            fprintf(stderr, "signet-tpm: %s: signal handler: %s\n", argv[1], strerror(errno));
            goto done;
        }
    }
    if (cancelled) {
        goto done;
    }
    /* No cancellation may interrupt the fork/group handoff. */
    if (sigprocmask(SIG_BLOCK, &cancellation, &original_mask) != 0) {
        fprintf(stderr, "signet-tpm: %s: block signals: %s\n", argv[1], strerror(errno));
        goto done;
    }
    pid_t child = fork();
    if (child == -1) {
        fprintf(stderr, "signet-tpm: %s: fork: %s\n", argv[1], strerror(errno));
        goto done;
    }
    if (child == 0) {
        if (setpgid(0, 0) != 0) {
            fprintf(stderr, "signet-tpm: %s: process group: %s\n", argv[1], strerror(errno));
            _exit(126);
        }
        action.sa_handler = SIG_DFL;
        for (unsigned i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
            if (sigaction(signals[i], &action, NULL) != 0) {
                fprintf(stderr, "signet-tpm: %s: restore signal handler: %s\n", argv[1], strerror(errno));
                _exit(126);
            }
        }
        if (sigprocmask(SIG_SETMASK, &original_mask, NULL) != 0) {
            fprintf(stderr, "signet-tpm: %s: restore signal mask: %s\n", argv[1], strerror(errno));
            _exit(126);
        }
        if (restart) {
            _exit(signet_broker_restart(config) == 0 ? 0 : 1);
        }
        execvp(argv[1], argv + 1);
        fprintf(stderr, "signet-tpm: %s: exec: %s\n", argv[1], strerror(errno));
        _exit(127);
    }
    /* Either side can run first; establish the group before enforcing a deadline. */
    if (setpgid(child, child) != 0 && errno != EACCES && errno != ESRCH) {
        fprintf(stderr, "signet-tpm: %s: process group: %s\n", argv[1], strerror(errno));
        kill(child, SIGKILL);
        reap_terminated(child, argv[1]);
        goto done;
    }
    if (sigprocmask(SIG_SETMASK, &original_mask, NULL) != 0) {
        fprintf(stderr, "signet-tpm: %s: restore signal mask: %s\n", argv[1], strerror(errno));
        kill(-child, SIGKILL);
        reap_terminated(child, argv[1]);
        goto done;
    }
    for (;;) {
        int status;
        if (cancelled) {
            fprintf(stderr, "signet-tpm: %s: cancelled by signal %d; tool terminated\n", argv[1], cancelled);
            if (kill(-child, SIGKILL) != 0 && errno != ESRCH) {
                fprintf(stderr, "signet-tpm: %s: terminate group: %s\n", argv[1], strerror(errno));
            }
            reap_terminated(child, argv[1]);
            goto done;
        }
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) {
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            if (restart && result != 0 && kill(-child, SIGKILL) != 0 && errno != ESRCH) {
                fprintf(stderr, "signet-tpm: %s: terminate group: %s\n", argv[1], strerror(errno));
            }
            break;
        }
        if (waited == -1 && errno != EINTR) {
            fprintf(stderr, "signet-tpm: %s: wait: %s\n", argv[1], strerror(errno));
            if (restart && kill(-child, SIGKILL) != 0 && errno != ESRCH) {
                fprintf(stderr, "signet-tpm: %s: terminate group: %s\n", argv[1], strerror(errno));
            }
            break;
        }
        int clock_failed = clock_gettime(CLOCK_MONOTONIC, &now) != 0;
        uint64_t now_ms = clock_failed ? 0 :
            (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
        if (clock_failed || now_ms >= deadline) {
            if (clock_failed) {
                fprintf(stderr, "signet-tpm: %s: clock: %s\n", argv[1], strerror(errno));
            } else {
                fprintf(stderr, "signet-tpm: %s: watchdog expired; tool terminated\n", argv[1]);
                result = 124;
            }
            if (kill(-child, SIGKILL) != 0 && errno != ESRCH) {
                fprintf(stderr, "signet-tpm: %s: terminate group: %s\n", argv[1], strerror(errno));
            }
            reap_terminated(child, argv[1]);
            break;
        }
        struct timespec delay = {.tv_nsec = 10000000};
        nanosleep(&delay, NULL);
    }
done:
    if (cancelled) {
        result = 128 + cancelled;
    }
    return result;
}
