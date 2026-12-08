ARCH ?= aarch64le
OUT = ../build/$(ARCH)
LIBTPMS = ../build/stage2-root-$(ARCH)/tmp/signet-stage2
CFLAGS = -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -std=gnu11 \
	-ffile-prefix-map=$(abspath ..)=. -fdebug-prefix-map=$(abspath ..)=.
ifneq ($(QNX_HOST),)
CFLAGS += -ffile-prefix-map=$(QNX_HOST)=/sdk/host -fdebug-prefix-map=$(QNX_HOST)=/sdk/host
endif
ifneq ($(QNX_TARGET),)
CFLAGS += -ffile-prefix-map=$(QNX_TARGET)=/sdk/target -fdebug-prefix-map=$(QNX_TARGET)=/sdk/target
endif
LDFLAGS = -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
SOURCES = vtpmd.c host_tcti.c ../vdev/vdev-tpm-tis/backend.c ../src/tcti/tcti-device.c

.PHONY: all clean test test-san test-integration
all: $(OUT)/vtpmd $(OUT)/vtpm-state-probe

$(OUT)/vtpmd: $(SOURCES) host_tcti.h ../vdev/vdev-tpm-tis/backend.h
	mkdir -p $(OUT)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) -I$(LIBTPMS)/include -I$(QNX_TARGET)/usr/include \
		$(SOURCES) -L$(LIBTPMS)/lib -L$(QNX_TARGET)/$(ARCH)/usr/lib \
		$(LDFLAGS) -ltpms -ltss2-esys -ltss2-mu -ltss2-sys -lcrypto -lsocket -lregex -o $@

$(OUT)/vtpm-state-probe: probe.c ../vdev/vdev-tpm-tis/backend.c ../vdev/vdev-tpm-tis/backend.h
	mkdir -p $(OUT)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) probe.c ../vdev/vdev-tpm-tis/backend.c \
		$(LDFLAGS) -lsocket -o $@

HOST_OUT = ../build/host
HOST_SAN_OUT = ../build/host-san
HOSTCC ?= cc
HOST_CPPFLAGS ?= $(shell pkg-config --cflags libtpms tss2-esys tss2-mu openssl)
HOST_LDFLAGS ?= $(shell pkg-config --libs-only-L libtpms tss2-esys tss2-mu openssl)
HOST_LIBS = -ltpms -ltss2-esys -ltss2-mu -ltss2-sys -lcrypto
# UBSan only: the test harness injects failures by --wrap=malloc, which ASan's
# allocator interception defeats. vdev tests (no malloc wraps) run under ASan+UBSan.
SAN_CFLAGS = -fsanitize=undefined -fno-omit-frame-pointer -g -O1
TEST_SRCS = test-vtpmd.c $(filter-out vtpmd.c,$(SOURCES))
WRAPFLAGS = -Wl,--wrap=RAND_bytes \
	-Wl,--wrap=Esys_NV_Read -Wl,--wrap=Esys_NV_Increment -Wl,--wrap=Esys_NV_DefineSpace \
	-Wl,--wrap=Esys_NV_UndefineSpace \
	-Wl,--wrap=EVP_DecryptInit_ex -Wl,--wrap=malloc \
	-Wl,--wrap=fsync -Wl,--wrap=rename -Wl,--wrap=write -Wl,--wrap=read

test: $(HOST_OUT)/test-vtpmd
	$(HOST_OUT)/test-vtpmd

test-san: $(HOST_SAN_OUT)/test-vtpmd
	$(HOST_SAN_OUT)/test-vtpmd

$(HOST_OUT)/test-vtpmd: test-vtpmd.c $(SOURCES) host_tcti.h
	mkdir -p $(HOST_OUT)
	$(HOSTCC) $(CFLAGS) $(HOST_CPPFLAGS) $(TEST_SRCS) \
		$(LDFLAGS) $(HOST_LDFLAGS) $(WRAPFLAGS) $(HOST_LIBS) -o $@

$(HOST_SAN_OUT)/test-vtpmd: test-vtpmd.c $(SOURCES) host_tcti.h
	mkdir -p $(HOST_SAN_OUT)
	$(HOSTCC) $(CFLAGS) $(SAN_CFLAGS) $(HOST_CPPFLAGS) $(TEST_SRCS) \
		$(LDFLAGS) $(HOST_LDFLAGS) $(WRAPFLAGS) $(HOST_LIBS) -o $@

$(HOST_OUT)/vtpmd: $(SOURCES) host_tcti.h
	mkdir -p $(HOST_OUT)
	$(HOSTCC) $(CFLAGS) $(HOST_CPPFLAGS) $(SOURCES) \
		$(LDFLAGS) $(HOST_LDFLAGS) $(HOST_LIBS) -o $@

test-integration: $(HOST_OUT)/vtpmd $(HOST_OUT)/test-vtpmd
	python3 test-daemon.py -v

clean:
	rm -f $(OUT)/vtpmd $(OUT)/vtpm-state-probe
