import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]


class TctiHandleTests(unittest.TestCase):
    def test_response_handles_are_recorded_only_after_successful_commands(self):
        source = (REPO / "src/tcti/tcti-device.c").read_text()
        source = "\n".join(
            line for line in source.splitlines() if not line.startswith("#include <tss2/")
        )
        harness = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#define TSS2_RC_SUCCESS 0
#define TSS2_TCTI_RC_BAD_CONTEXT 1
#define TSS2_TCTI_RC_BAD_REFERENCE 2
#define TSS2_TCTI_RC_BAD_SEQUENCE 3
#define TSS2_TCTI_RC_BAD_VALUE 4
#define TSS2_TCTI_RC_IO_ERROR 5
#define TSS2_TCTI_RC_INSUFFICIENT_BUFFER 6
#define TPM2_CC_CreatePrimary 0x131
#define TPM2_CC_Load 0x157
#define TPM2_CC_ContextLoad 0x161
#define TPM2_CC_FlushContext 0x165
#define TPM2_CC_LoadExternal 0x167
#define TPM2_CC_StartAuthSession 0x176
#define TPM2_CC_CreateLoaded 0x191
typedef unsigned TSS2_RC;
typedef void TSS2_TCTI_CONTEXT;
typedef struct { struct { uint64_t magic; unsigned version;
    TSS2_RC (*transmit)(void *, size_t, const uint8_t *);
    TSS2_RC (*receive)(void *, size_t *, uint8_t *, int32_t);
    void (*finalize)(void *); } v1; } TSS2_TCTI_CONTEXT_COMMON_V2;
typedef struct { unsigned version; const char *name, *description, *config_help;
    TSS2_RC (*init)(void *, size_t *, const char *); } TSS2_TCTI_INFO;
/* SOURCE */
int main(void) {
    int pipefd[2]; assert(pipe(pipefd) == 0);
    struct tcti_device t = {0};
    t.common.v1.magic = TCTI_DEVICE_MAGIC;
    t.fd = pipefd[0];
    t.handles_fd = open("handles", O_WRONLY | O_CREAT | O_APPEND, 0600);
    assert(t.handles_fd >= 0);
    const unsigned codes[] = {TPM2_CC_CreatePrimary, TPM2_CC_Load,
        TPM2_CC_ContextLoad, TPM2_CC_LoadExternal, TPM2_CC_StartAuthSession,
        TPM2_CC_FlushContext, TPM2_CC_Load, 0x17b, TPM2_CC_CreateLoaded};
    for (unsigned n = 0; n < sizeof(codes) / sizeof(codes[0]); n++) {
        uint8_t response[14] = {0x80, 1, 0, 0, 0, 14, 0, 0, 0, 0,
                                 0x80, 0, 0, 2};
        if (n == 6) response[9] = 1;
        assert(write(pipefd[1], response, sizeof(response)) == sizeof(response));
        t.command_code = codes[n]; t.command_handle = 0x03000000;
        t.state = READY_TO_RECEIVE; t.have_header = 0;
        size_t size = 0;
        assert(tcti_receive(&t, &size, NULL, -1) == 0);
        assert(size == sizeof(response));
        uint8_t output[14];
        assert(tcti_receive(&t, &size, output, -1) == 0);
    }
    tcti_finalize(&t); close(pipefd[1]);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.c").write_text(harness.replace("/* SOURCE */", source))
            subprocess.run(
                ["cc", "-Wall", "-Wextra", "-Werror", "test.c", "-o", "test"],
                cwd=root,
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(["./test"], cwd=root, env=os.environ, check=True)
            self.assertEqual(
                (root / "handles").read_text().splitlines(),
                ["+ 0x80000002"] * 5 + ["- 0x03000000", "+ 0x80000002"],
            )

    def test_response_shorter_than_its_header_is_rejected(self):
        source = (REPO / "src/tcti/tcti-device.c").read_text()
        source = "\n".join(
            line for line in source.splitlines() if not line.startswith("#include <tss2/")
        )
        harness = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#define TSS2_RC_SUCCESS 0
#define TSS2_TCTI_RC_BAD_CONTEXT 1
#define TSS2_TCTI_RC_BAD_REFERENCE 2
#define TSS2_TCTI_RC_BAD_SEQUENCE 3
#define TSS2_TCTI_RC_BAD_VALUE 4
#define TSS2_TCTI_RC_IO_ERROR 5
#define TSS2_TCTI_RC_INSUFFICIENT_BUFFER 6
#define TPM2_CC_CreatePrimary 0x131
#define TPM2_CC_Load 0x157
#define TPM2_CC_ContextLoad 0x161
#define TPM2_CC_FlushContext 0x165
#define TPM2_CC_LoadExternal 0x167
#define TPM2_CC_StartAuthSession 0x176
#define TPM2_CC_CreateLoaded 0x191
typedef unsigned TSS2_RC;
typedef void TSS2_TCTI_CONTEXT;
typedef struct { struct { uint64_t magic; unsigned version;
    TSS2_RC (*transmit)(void *, size_t, const uint8_t *);
    TSS2_RC (*receive)(void *, size_t *, uint8_t *, int32_t);
    void (*finalize)(void *); } v1; } TSS2_TCTI_CONTEXT_COMMON_V2;
typedef struct { unsigned version; const char *name, *description, *config_help;
    TSS2_RC (*init)(void *, size_t *, const char *); } TSS2_TCTI_INFO;
/* SOURCE */
int main(void) {
    int pipefd[2]; assert(pipe(pipefd) == 0);
    struct tcti_device t = {0};
    t.common.v1.magic = TCTI_DEVICE_MAGIC;
    t.fd = pipefd[0];
    t.handles_fd = -1;
    for (unsigned claimed = 0; claimed < HEADER_SIZE; claimed++) {
        uint8_t header[HEADER_SIZE] = {0x80, 1, 0, 0, 0, (uint8_t)claimed, 0, 0, 0, 0};
        assert(write(pipefd[1], header, sizeof(header)) == sizeof(header));
        t.state = READY_TO_RECEIVE; t.have_header = 0;
        size_t size = 4;
        uint8_t small[4];
        assert(tcti_receive(&t, &size, small, -1) == TSS2_TCTI_RC_IO_ERROR);
        assert(t.state == READY_TO_TRANSMIT && t.have_header == 0);
    }
    tcti_finalize(&t); close(pipefd[1]);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test.c").write_text(harness.replace("/* SOURCE */", source))
            subprocess.run(
                ["cc", "-Wall", "-Wextra", "-Werror", "test.c", "-o", "test"],
                cwd=root, check=True, capture_output=True, text=True,
            )
            subprocess.run(["./test"], cwd=root, env=os.environ, check=True)

if __name__ == "__main__":
    unittest.main()
