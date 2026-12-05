ARCH ?= aarch64le
OUT = ../../build/$(ARCH)
CFLAGS = -std=gnu11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
	-ffile-prefix-map=$(abspath ../..)=. -fdebug-prefix-map=$(abspath ../..)=.
LDFLAGS = -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now
SOURCES = plugin.c tis-device.c tis-worker.c backend.c
HEADERS = tis-device.h tis-worker.h backend.h ../../src/devc-tpm/tpm.h

$(OUT)/vdev-tpm-tis.so: $(SOURCES) $(HEADERS)
	mkdir -p $(OUT)
	qcc -Vgcc_nto$(ARCH) $(CFLAGS) -shared -fPIC $(LDFLAGS) \
		-Wl,-soname,vdev-tpm-tis.so -o $@ $(SOURCES) -lsocket

HOST_OUT = ../../build/host
HOSTCC ?= cc
.PHONY: test
test: $(HOST_OUT)/test-vdev-tis $(HOST_OUT)/test-vdev-backend $(HOST_OUT)/test-vdev-worker
	$(HOST_OUT)/test-vdev-tis
	$(HOST_OUT)/test-vdev-backend
	$(HOST_OUT)/test-vdev-worker

$(HOST_OUT)/test-vdev-tis: test-tis.c tis-device.c backend.c $(HEADERS)
	mkdir -p $(HOST_OUT)
	$(HOSTCC) $(CFLAGS) $(LDFLAGS) -o $@ test-tis.c tis-device.c

$(HOST_OUT)/test-vdev-backend: test-backend.c backend.c backend.h
	mkdir -p $(HOST_OUT)
	$(HOSTCC) $(CFLAGS) $(LDFLAGS) -o $@ test-backend.c backend.c

$(HOST_OUT)/test-vdev-worker: test-worker.c tis-worker.c tis-device.c backend.c $(HEADERS)
	mkdir -p $(HOST_OUT)
	$(HOSTCC) $(CFLAGS) $(LDFLAGS) -pthread -o $@ test-worker.c tis-worker.c tis-device.c backend.c
