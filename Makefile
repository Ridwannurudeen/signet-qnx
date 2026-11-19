# Cross-builds the QNX 8.0 x86_64 parts. Source the SDP first: . ~/qnx800/qnxsdp-env.sh
CC = qcc -Vgcc_ntox86_64
CFLAGS = -Wall -Wextra -O2 -g -std=gnu11
OUT = build

all: $(OUT)/devc-tpm $(OUT)/tpmprobe $(OUT)/libtss2-tcti-device.so.0 $(OUT)/signet-measure $(OUT)/signet-controller

$(OUT):
	mkdir -p $(OUT)

$(OUT)/devc-tpm: src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c src/devc-tpm/tpm.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c

$(OUT)/tpmprobe: src/tpmprobe/tpmprobe.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

$(OUT)/libtss2-tcti-device.so.0: src/tcti/tcti-device.c | $(OUT)
	$(CC) $(CFLAGS) -shared -fPIC -Wl,-soname,libtss2-tcti-device.so.0 -o $@ $<

$(OUT)/signet-measure: src/measure/signet-measure.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $< -ltss2-esys -ltss2-tctildr -lcrypto

$(OUT)/signet-controller: src/controller/signet-controller.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $< -lcrypto

clean:
	rm -rf $(OUT)

.PHONY: all clean
