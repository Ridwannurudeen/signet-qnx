# Cross-builds the QNX 8.0 x86_64 parts. Source the SDP first: . ~/qnx800/qnxsdp-env.sh
CC = qcc -Vgcc_ntox86_64
CFLAGS = -Wall -Wextra -O2 -g -std=gnu11
OUT = build

all: $(OUT)/devc-tpm $(OUT)/tpmprobe

$(OUT):
	mkdir -p $(OUT)

$(OUT)/devc-tpm: src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c src/devc-tpm/tpm.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c

$(OUT)/tpmprobe: src/tpmprobe/tpmprobe.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(OUT)

.PHONY: all clean
