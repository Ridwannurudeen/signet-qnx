# Cross-builds the QNX 8.0 parts. Source the SDP first: . ~/qnx800/qnxsdp-env.sh
ARCH ?= x86_64
CC = qcc -Vgcc_nto$(ARCH)
CFLAGS = -Wall -Wextra -Werror -O2 -g -std=gnu11
OUT = build/$(ARCH)
DEBUG = $(OUT)/debug
STRIP = nto$(patsubst aarch64le,aarch64,$(ARCH))-strip
PREFIX_MAPS = "-ffile-prefix-map=$(CURDIR)=." "-fdebug-prefix-map=$(CURDIR)=." \
              "-ffile-prefix-map=$(QNX_HOST)=/qnx/host" "-fdebug-prefix-map=$(QNX_HOST)=/qnx/host" \
              "-ffile-prefix-map=$(QNX_TARGET)=/qnx/target" "-fdebug-prefix-map=$(QNX_TARGET)=/qnx/target"
RELEASE_CC = $(CC) $(CFLAGS) $(PREFIX_MAPS) -D_FORTIFY_SOURCE=2 -Wl,-z,noexecstack

all: $(OUT)/devc-tpm $(OUT)/tpmprobe $(OUT)/libtss2-tcti-device.so.0 $(OUT)/signet-measure $(OUT)/signet-tpm $(OUT)/signet-controller

$(DEBUG):
	mkdir -p $@

$(OUT)/%: $(DEBUG)/%.debug
	$(STRIP) --strip-all -o $@ $<

$(DEBUG)/devc-tpm.debug: src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c src/devc-tpm/tpm.h Makefile | $(DEBUG)
	$(RELEASE_CC) -o $@ src/devc-tpm/main.c src/devc-tpm/tis.c src/devc-tpm/crb.c

$(DEBUG)/tpmprobe.debug: src/tpmprobe/tpmprobe.c Makefile | $(DEBUG)
	$(RELEASE_CC) -o $@ $<

$(DEBUG)/libtss2-tcti-device.so.0.debug: src/tcti/tcti-device.c Makefile | $(DEBUG)
	$(RELEASE_CC) -shared -fPIC -Wl,-soname,libtss2-tcti-device.so.0 -o $@ $<

$(DEBUG)/signet-measure.debug: src/measure/signet-measure.c src/measure/signet-broker.h Makefile | $(DEBUG)
	$(RELEASE_CC) -o $@ $< -ltss2-esys -ltss2-tctildr -lcrypto

$(DEBUG)/signet-tpm.debug: src/broker/signet-tpm.c src/measure/signet-broker.c src/measure/signet-broker.h Makefile | $(DEBUG)
	$(RELEASE_CC) -o $@ src/broker/signet-tpm.c src/measure/signet-broker.c -ltss2-tctildr

$(DEBUG)/signet-controller.debug: src/controller/signet-controller.c Makefile | $(DEBUG)
	$(RELEASE_CC) -o $@ $< -lcrypto

clean:
	rm -rf $(OUT)

.PHONY: all clean
.DELETE_ON_ERROR:
