/*
 * devc-tpm: TPM 2.0 driver for QNX 8.0. One struct tpm per device; the interface
 * code (TIS FIFO or CRB) fills in the mappings and the transmit function.
 */
#ifndef TPM_H
#define TPM_H

#include <stddef.h>
#include <stdint.h>

/* Largest command or response we accept; TPM2_GetCapability reports 4096 on most parts. */
#define TPM_BUFSIZE 4096
#define TPM_HEADER_SIZE 10
/* Includes locality, command transfer and response; below signet-tpm's watchdog. */
#define TPM_COMMAND_TIMEOUT_MS 25000

/* PC Client PTP: locality 0 registers start here on x86, one 4 KB page per locality. */
#define TPM_DEFAULT_BASE 0xFED40000ULL
#define TPM_LOCALITY_SIZE 0x1000

/* Registers both interfaces share. */
#define TPM_INTERFACE_ID 0x30
#define TPM_INTERFACE_TYPE_CRB 0x1

struct tpm {
    volatile uint8_t *regs;
    volatile uint8_t *cmd_buf;
    volatile uint8_t *rsp_buf;
    uint32_t cmd_size;
    uint32_t rsp_size;
    uint64_t deadline;
    int irq;
    int irq_id;
    int irq_tested;
    int irq_disabled;
    int irq_seen;
    int irq_enabled;
    int irq_go;
    int (*cancelled)(void *arg);
    void *cancel_arg;
    const char *name;
    /* Sends one whole command and collects one whole response. Returns an errno value. */
    int (*transmit)(struct tpm *t, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
                    size_t *rsp_len);
};

static inline int tpm_cancelled(struct tpm *t) {
    return t->cancelled != NULL && t->cancelled(t->cancel_arg);
}

int tis_init(struct tpm *t);
int crb_init(struct tpm *t);

uint32_t tpm_be32(const uint8_t *p);
uint64_t tpm_now_ms(void);
void tpm_pause(void);
volatile uint8_t *tpm_map(uint64_t phys, size_t len);

#endif
