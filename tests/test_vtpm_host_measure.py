"""The host-chain manifest is well formed and names the guest image last."""
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[1]


class HostMeasureManifestTests(unittest.TestCase):
    def test_manifest_is_well_formed(self):
        lines = (REPO / "host/vtpm-host-measure.list").read_text().splitlines()
        entries = []
        for line in lines:
            if not line or line.startswith("#"):
                continue
            pcr, path = line.split()
            entries.append((int(pcr), path))
        self.assertTrue(entries)
        self.assertTrue(all(pcr in (8, 9, 10) for pcr, _ in entries))
        self.assertTrue(all(path.startswith("/data/") for _, path in entries))
        self.assertEqual(entries[-1], (10, "/data/inner-genuine.ifs"))


if __name__ == "__main__":
    unittest.main()
