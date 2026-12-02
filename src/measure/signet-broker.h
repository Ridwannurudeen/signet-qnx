#ifndef SIGNET_BROKER_H
#define SIGNET_BROKER_H

#define SIGNET_DEVICE_TCTI "device:/dev/tpm0"

int signet_broker_restart(const char *tcti_conf);

#endif
