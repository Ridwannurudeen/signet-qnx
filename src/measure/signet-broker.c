#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/neutrino.h>
#include <sys/wait.h>
#include <tss2/tss2_tctildr.h>

#include "signet-broker.h"

/* The caller supervises this entire operation with its process-group watchdog. */
int signet_broker_restart(const char *tcti_conf) {
    char *module = strdup(tcti_conf);
    if (module == NULL) {
        perror("signet-tpm: broker configuration");
        return -1;
    }
    char *config = strchr(module, ':');
    if (config != NULL) {
        *config++ = '\0';
    }
    TSS2_TCTI_INFO *info = NULL;
    TSS2_RC rc = Tss2_TctiLdr_GetInfo(module, &info);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "signet-tpm: TCTI module %s: rc 0x%x\n", module, rc);
        free(module);
        return -1;
    }
    int is_broker = strcmp(info->name, "tcti_tabrm") == 0;
    Tss2_TctiLdr_FreeInfo(&info);
    if (!is_broker) {
        free(module);
        return 1;
    }
    const char *path = config != NULL && *config != '\0' ? config : "/dev/tpmrm0";
    if (strcmp(path, "/dev/tpmrm0") != 0) {
        fprintf(stderr, "signet-tpm: restart requires /dev/tpmrm0\n");
        free(module);
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
        fprintf(stderr, "signet-tpm: broker device: %s\n", strerror(errno));
        free(module);
        return -1;
    }
    struct _server_info server;
    int result = ConnectServerInfo(0, fd, &server);
    close(fd);
    if (result == -1 || server.pid <= 1 || server.pid == getpid()) {
        fprintf(stderr, "signet-tpm: broker server lookup failed\n");
        free(module);
        return -1;
    }
    pid_t previous = server.pid;
    if (kill(previous, SIGKILL) != 0) {
        fprintf(stderr, "signet-tpm: broker terminate: %s\n", strerror(errno));
        free(module);
        return -1;
    }
    while (kill(previous, 0) == 0) {
        usleep(10000);
    }
    if (errno != ESRCH) {
        fprintf(stderr, "signet-tpm: broker termination status: %s\n", strerror(errno));
        free(module);
        return -1;
    }
    pid_t child = fork();
    if (child == -1) {
        perror("signet-tpm: broker restart fork");
        free(module);
        return -1;
    }
    if (child == 0) {
        if (unsetenv("SIGNET_TPM_HANDLES") != 0) {
            perror("signet-tpm: broker restart environment");
            _exit(126);
        }
        int output = open("/dev/null", O_RDWR);
        if (output == -1 || dup2(output, STDIN_FILENO) == -1 ||
            dup2(output, STDOUT_FILENO) == -1 || dup2(output, STDERR_FILENO) == -1) {
            perror("signet-tpm: broker restart output");
            _exit(126);
        }
        if (output > STDERR_FILENO) {
            close(output);
        }
        execlp("tabrm", "tabrm", "-C", "/system/etc/tabrm.cfg", (char *)NULL);
        perror("signet-tpm: broker restart exec");
        _exit(127);
    }
    for (;;) {
        int status;
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child || (waited == -1 && errno != EINTR)) {
            fprintf(stderr, "signet-tpm: broker exited before readiness\n");
            free(module);
            return -1;
        }
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd != -1) {
            result = ConnectServerInfo(0, fd, &server);
            close(fd);
            if (result != -1 && server.pid == child) {
                free(module);
                return 0;
            }
        } else if (errno != ENOENT && errno != ENXIO) {
            fprintf(stderr, "signet-tpm: broker readiness: %s\n", strerror(errno));
            free(module);
            return -1;
        }
        usleep(10000);
    }
}
