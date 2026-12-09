import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
static uint8_t canned[64];
static size_t canned_len;
static ssize_t fake_read(int fd, void *buffer, size_t size) {
    (void)fd; (void)size;
    memcpy(buffer, canned, canned_len);
    return (ssize_t)canned_len;
}
static ssize_t fake_write(int fd, const void *buffer, size_t size) {
    (void)fd; (void)buffer;
    return (ssize_t)size;
}
#define read fake_read
#define write fake_write
#define main probe_main
#include "SOURCE"
#undef main
#undef read
#undef write
static void respond(size_t length, size_t selection_size, size_t declared_digests) {
    memset(canned, 0, sizeof(canned));
    canned[0] = 0x80; canned[1] = 1;
    canned[5] = (uint8_t)length;
    /* updateCounter (4), selection count (4), hash (2), then size and bitmap */
    canned[17] = 0; canned[18] = 0; canned[19] = 0;
    if (length > 20) canned[20] = (uint8_t)selection_size;
    if (length > 20 + selection_size + 4) canned[20 + selection_size + 4] = (uint8_t)declared_digests;
    canned_len = length;
}
int main(void) {
    fd = 3;
    respond(10, 0, 0);
    assert(pcr_read(0) == 1);
    respond(20, 0, 0);
    assert(pcr_read(0) == 1);
    respond(24, 200, 0);
    assert(pcr_read(0) == 1);
    respond(26, 3, 8);
    assert(pcr_read(0) == 1);
    respond(10, 0, 0);
    assert(get_random() == 1);
    return 0;
}
"""


class TpmprobeBoundsTests(unittest.TestCase):
    def test_short_responses_are_rejected_without_reading_past_them(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = str(REPO / "src/tpmprobe/tpmprobe.c")
            (root / "test.c").write_text(HARNESS.replace("SOURCE", source))
            subprocess.run(
                ["cc", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                 "test.c", "-o", "test"],
                cwd=root, check=True, capture_output=True, text=True,
            )
            result = subprocess.run(["./test"], cwd=root, env=os.environ,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.count("malformed"), 5, result.stdout)


if __name__ == "__main__":
    unittest.main()