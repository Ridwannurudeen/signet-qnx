#include <devctl.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/procfs.h>
#include <unistd.h>

static int check_page(int fd, uintptr_t address, unsigned expected, const char *name)
{
    procfs_mapinfo page = { .vaddr = address };
    int count = 0;
    int err = devctl(fd, DCMD_PROC_PTINFO, &page, sizeof(page), &count);
    if (err != 0) {
        fprintf(stderr, "%s page query: %s\n", name, strerror(err));
        return 1;
    }
    /* An unmapped address can return the next mapping instead. */
    if (count < 1 || address < page.vaddr || address - page.vaddr >= page.size) {
        fprintf(stderr, "%s page absent from page table\n", name);
        return 1;
    }
    unsigned prot = page.flags & (PROT_READ | PROT_WRITE | PROT_EXEC);
    if (prot != expected) {
        fprintf(stderr, "%s page protection %#x, expected %#x\n", name, prot, expected);
        return 1;
    }
    return 0;
}

int main(void)
{
    volatile char stack_byte = 1;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/ctl", (long)getpid());
    int fd = open(path, O_RDONLY);
    if (fd == -1) {
        perror(path);
        return 1;
    }
    int failed = check_page(fd, (uintptr_t)&stack_byte, PROT_READ | PROT_WRITE, "stack") ||
                 check_page(fd, (uintptr_t)&main, PROT_READ | PROT_EXEC, "text");
    close(fd);
    if (!failed)
        puts("stack page RW, text page RX");
    return failed;
}
