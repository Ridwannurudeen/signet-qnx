#include <stdint.h>

typedef uint64_t efi_status_t;
typedef struct { uint8_t bytes[16]; } efi_guid_t;
typedef struct { efi_guid_t guid; void *table; } efi_configuration_t;

typedef struct {
    uint8_t header[24];
    void *raise_tpl, *restore_tpl;
    efi_status_t (*allocate_pages)(uint32_t, uint32_t, uint64_t, uint64_t *);
    efi_status_t (*free_pages)(uint64_t, uint64_t);
    efi_status_t (*get_memory_map)(uint64_t *, void *, uint64_t *, uint64_t *, uint32_t *);
    void *allocate_pool, *free_pool;
    void *events[6], *protocols[9], *images[4];
    efi_status_t (*exit_boot_services)(void *, uint64_t);
} efi_boot_t;

typedef struct {
    void *reset;
    efi_status_t (*output_string)(void *, const uint16_t *);
} efi_console_t;

typedef struct {
    uint8_t header[24];
    uint16_t *vendor;
    uint32_t revision;
    void *input_handle, *input, *output_handle;
    efi_console_t *output;
    void *error_handle, *error, *runtime;
    efi_boot_t *boot;
    uint64_t table_count;
    efi_configuration_t *tables;
} efi_system_t;

extern const uint8_t raw_start[], raw_end[];
extern uint64_t arm_current_el(void);
extern void arm_enter_raw(void *, uint64_t, uint64_t) __attribute__((noreturn));

#define EFI_ERROR(code) ((1ULL << 63) | (code))

efi_status_t efi_main(void *handle, efi_system_t *system)
{
    const efi_guid_t fdt_guid = {{0xd5, 0x21, 0xb6, 0xb1, 0x9c, 0xf1, 0xa5, 0x41,
                                0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0}};
    void *dtb = 0;
    efi_status_t status = EFI_ERROR(3); /* EFI_UNSUPPORTED */
    if (arm_current_el() != (1U << 2))
        goto fail;
    status = EFI_ERROR(14); /* EFI_NOT_FOUND */
    for (uint64_t i = 0; i < system->table_count; i++) {
        unsigned j = 0;
        while (j < 16 && system->tables[i].guid.bytes[j] == fdt_guid.bytes[j])
            j++;
        if (j == 16)
            dtb = system->tables[i].table;
    }
    if (!dtb)
        goto fail;

    uint64_t target = 0x40080000;
    uint64_t length = (uint64_t)(raw_end - raw_start);
    uint64_t pages = (length + 4095) / 4096;
    status = system->boot->allocate_pages(2, 1, pages, &target);
    if (status)
        goto fail;
    for (uint64_t i = 0; i < length; i++)
        ((volatile uint8_t *)target)[i] = raw_start[i];

    /* Keep the buffer file-backed for the measured PE layout. */
    static uint8_t map[65536] = {1};
    uint64_t key, descriptor_size;
    uint32_t version;
    int exit_attempted = 0;
    for (unsigned attempt = 0; attempt < 2; attempt++) {
        uint64_t map_size = sizeof(map);
        status = system->boot->get_memory_map(&map_size, map, &key, &descriptor_size, &version);
        if (status)
            break;
        exit_attempted = 1;
        status = system->boot->exit_boot_services(handle, key);
        if (!status)
            arm_enter_raw(dtb, target, length);
        /* Only a stale map key is retryable. Firmware may already be partially shut down. */
        if (status != EFI_ERROR(2)) /* EFI_INVALID_PARAMETER */
            break;
    }
    if (exit_attempted)
        return status;
    system->boot->free_pages(target, pages);

fail:
    system->output->output_string(system->output,
        (const uint16_t *)u"Signet: ARM EFI handoff failed\r\n");
    return status;
}

/* AAPCS64 passes the DTB, page-aligned destination and payload length in x0-x2. */
__asm__(
    ".text\n"
    ".balign 4\n"
    ".type arm_current_el, %function\n"
    "arm_current_el:\n"
    "mrs x0, CurrentEL\n"
    "ret\n"
    ".type arm_enter_raw, %function\n"
    "arm_enter_raw:\n"
    "msr daifset, #15\n"
    "mrs x5, ctr_el0\n"
    "ubfx x5, x5, #16, #4\n"
    "mov x6, #4\n"
    "lsl x5, x6, x5\n"
    "add x3, x1, x2\n"
    "mov x4, x1\n"
    "1: dc cvac, x4\n"
    "add x4, x4, x5\n"
    "cmp x4, x3\n"
    "b.lo 1b\n"
    "dsb sy\n"
    "ic iallu\n"
    "dsb sy\n"
    "mrs x3, sctlr_el1\n"
    "bic x3, x3, #1\n"
    "bic x3, x3, #4\n"
    "bic x3, x3, #4096\n"
    "msr sctlr_el1, x3\n"
    "isb\n"
    "mov x4, x1\n"
    "mov x1, xzr\n"
    "mov x2, xzr\n"
    "mov x3, xzr\n"
    "br x4\n"
);
