import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
import unittest


REPO = Path(__file__).resolve().parents[1]
DAEMON = Path(os.environ.get("SIGNET_VTPMD", REPO / "build/host/vtpmd"))
SWTPM = Path(os.environ.get("SIGNET_SWTPM", Path.home() / "signet-tools/prefix/bin/swtpm"))
UNIT = Path(os.environ.get("SIGNET_VTPMD_UNIT", DAEMON.with_name("test-vtpmd")))
PORT = int(os.environ.get("SIGNET_TEST_TPM_PORT", "23258"))


def command(code, body=b"", sessions=False):
    return struct.pack(">HII", 0x8002 if sessions else 0x8001, 10 + len(body), code) + body


def exchange(client, data):
    client.sendall(data)
    response = bytearray()
    length = 10
    while len(response) < length:
        part = client.recv(length - len(response))
        if not part:
            raise RuntimeError("daemon closed a TPM response")
        response.extend(part)
        if len(response) == 10:
            length = struct.unpack_from(">I", response, 2)[0]
    return bytes(response)


class DaemonTests(unittest.TestCase):
    next_index = 0x01810010

    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp(prefix="signet-daemon-"))
        cls.tpm_dir = cls.root / "host"
        cls.tpm_dir.mkdir(mode=0o700)
        cls.tpm_log = (cls.root / "swtpm.log").open("wb")
        tpm_env = os.environ.copy()
        tpm_env["LD_LIBRARY_PATH"] = str(SWTPM.parent.parent / "lib") + ":" + tpm_env.get(
            "LD_LIBRARY_PATH", ""
        )
        cls.tpm = subprocess.Popen(
            [str(SWTPM), "socket", "--tpm2", "--tpmstate", f"dir={cls.tpm_dir}",
             "--server", f"type=tcp,port={PORT},bindaddr=127.0.0.1",
             "--ctrl", f"type=unixio,path={cls.tpm_dir}/ctrl",
             "--flags", "not-need-init,startup-clear"],
            stdout=cls.tpm_log, stderr=subprocess.STDOUT, env=tpm_env,
        )
        for _ in range(100):
            if cls.tpm.poll() is not None:
                raise RuntimeError((cls.root / "swtpm.log").read_text())
            try:
                with socket.create_connection(("127.0.0.1", PORT), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.02)
        raise RuntimeError("test host TPM did not listen")

    @classmethod
    def tearDownClass(cls):
        cls.tpm.terminate()
        cls.tpm.wait(timeout=5)
        cls.tpm_log.close()
        shutil.rmtree(cls.root)

    def setUp(self):
        self.directory = self.root / self.id().split(".")[-1]
        self.directory.mkdir(mode=0o700)
        self.index = DaemonTests.next_index
        DaemonTests.next_index += 1
        self.children = []
        self.logs = []

    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
        for log in self.logs:
            log.close()

    def launch(self, provision=False, directory=None, guest="guest-a", ready=True,
               expected=None, host_tpm=None, extra=()):
        directory = directory or self.directory
        log_path = self.root / f"log-{len(self.logs)}-{self.id().split('.')[-1]}"
        log = log_path.open("wb")
        self.logs.append(log)
        args = [str(DAEMON), "--host-tpm", host_tpm or f"tcp:127.0.0.1:{PORT}",
                "--state-dir", str(directory), "--guest-id", guest,
                "--socket", f"{directory}/backend.sock", "--nv-index", hex(self.index),
                "--pid-file", f"{directory}/pid"]
        if provision:
            args.extend(["--provision", "yes"])
        args.extend(extra)
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        self.children.append(process)
        if not ready:
            self.assertEqual(process.wait(timeout=15), 1, log_path.read_text())
            self.assertNotIn("listening on", log_path.read_text())
            if expected is not None:
                self.assertIn(f"vtpmd: {expected}\n", log_path.read_text())
                self.assertFalse((directory / "backend.sock").exists())
            return process
        for _ in range(500):
            if process.poll() is not None:
                self.fail(log_path.read_text())
            if "listening on" in log_path.read_text():
                return process
            time.sleep(0.02)
        self.fail("daemon did not listen: " + log_path.read_text())

    def connect(self):
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(10)
        client.connect(str(self.directory / "backend.sock"))
        return client

    def stop(self, process):
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=5), 0)
        self.assertFalse((self.directory / "backend.sock").exists())

    def test_salted_seal_reload_and_rollback(self):
        process = self.launch(provision=True)
        self.assertEqual(stat.S_IMODE((self.directory / "backend.sock").stat().st_mode), 0o600)
        with self.connect() as client:
            self.assertEqual(exchange(client, command(0x144, b"\x00\x00"))[6:10], b"\0" * 4)
        self.stop(process)
        old = (self.directory / "permanent.bin").read_bytes()
        process = self.launch()
        with self.connect() as client:
            self.assertEqual(exchange(client, command(0x144, b"\x00\x00"))[6:10], b"\0" * 4)
            password = bytes.fromhex("400000090000000000")
            body = struct.pack(">II", 0x40000001, len(password)) + password + b"\0\x01x"
            self.assertEqual(exchange(client, command(0x129, body, True))[6:10], b"\0" * 4)
        self.stop(process)
        newer = (self.directory / "permanent.bin").read_bytes()
        self.assertGreater(int.from_bytes(newer[8:16], "big"), int.from_bytes(old[8:16], "big"))
        (self.directory / "permanent.bin").write_bytes(old)
        self.launch(ready=False, expected="state epoch mismatch")
        (self.directory / "permanent.bin").write_bytes(newer)
        self.stop(self.launch())

    def test_host_pcr_policy_session_unseals_until_a_host_pcr_changes(self):
        # The key is sealed under a PCR policy and unsealed through an encrypted policy
        # session; a later change of a policy PCR must close it.
        policy = ("--host-pcr-policy", "8,9,10")
        self.stop(self.launch(provision=True, extra=policy))
        self.assertTrue((self.directory / "host-key.bin").exists())
        process = self.launch(extra=policy)
        with self.connect() as client:
            self.assertEqual(exchange(client, command(0x144, b"\x00\x00"))[6:10], b"\0" * 4)
        self.stop(process)
        # TPM2_PCR_Extend of host PCR 8 (SHA-256) with an empty-password session.
        password = bytes.fromhex("400000090000000000")
        extend = (
            struct.pack(">I", 8)
            + struct.pack(">I", len(password)) + password
            + struct.pack(">IH", 1, 0x000B) + bytes(range(32))
        )
        with socket.create_connection(("127.0.0.1", PORT), timeout=5) as host:
            host.settimeout(10)
            self.assertEqual(exchange(host, command(0x182, extend, True))[6:10], b"\0" * 4)
        self.launch(ready=False, expected="host key unseal failed rc=0x99d", extra=policy)

    def test_missing_state_and_reprovision_fail(self):
        self.stop(self.launch(provision=True))
        (self.directory / "permanent.bin").unlink()
        self.launch(ready=False, expected="state missing")
        (self.directory / "host-key.bin").unlink()
        self.launch(provision=True, ready=False)

    def test_initial_provision_definition_response_signal(self):
        self.provision_signal_cases(0)

    def test_initial_provision_ambiguous_definition(self):
        self.provision_signal_cases(1)

    def test_initial_provision_key_failure_restores_mask(self):
        self.provision_signal_cases(2)

    def provision_signal_cases(self, failure):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=number):
                directory = self.directory / str(number)
                directory.mkdir(mode=0o700)
                index = DaemonTests.next_index
                DaemonTests.next_index += 1
                result = subprocess.run(
                    [str(UNIT), "--provision-signal", f"tcp:127.0.0.1:{PORT}",
                     str(directory), hex(index), str(number), str(failure)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stdout.decode())
                self.assertIn(b"native definition-boundary signal", result.stdout)
                self.assertEqual((directory / "permanent.bin").exists(), failure == 0)
                self.assertFalse((directory / "backend.sock").exists())

    def test_shared_key_guest_binding_and_tamper(self):
        self.stop(self.launch(provision=True))
        other = self.root / "other-guest"
        other.mkdir(mode=0o700)
        for name in ("host-key.bin", "permanent.bin"):
            shutil.copyfile(self.directory / name, other / name)
            (other / name).chmod(0o600)
        self.launch(directory=other, guest="guest-b", ready=False,
                    expected="state authentication failed")
        blob = bytearray((self.directory / "permanent.bin").read_bytes())
        blob[-1] ^= 1
        (self.directory / "permanent.bin").write_bytes(blob)
        self.launch(ready=False, expected="state authentication failed")

    def test_missing_requires_enoent_and_host_failure_is_distinct(self):
        self.stop(self.launch(provision=True))
        bundle = self.directory / "permanent.bin"
        bundle.chmod(0o644)
        self.launch(ready=False, expected="state file validation failed")
        bundle.chmod(0o600)
        self.launch(ready=False, host_tpm=f"device:{self.directory}/absent-device",
                    expected="host TPM connection failed")
        bundle.rename(self.directory / "saved-state")
        bundle.symlink_to(self.directory / "absent-state")
        self.launch(ready=False, expected="state I/O failed")
        bundle.unlink()
        self.launch(ready=False, expected="state missing")
        (self.directory / "saved-state").rename(bundle)
        self.stop(self.launch())

    def test_single_writer_and_idle_shutdown(self):
        process = self.launch(provision=True)
        self.launch(ready=False)
        with self.connect() as client:
            client.sendall(b"\x80")
            start = time.monotonic()
            self.stop(process)
            self.assertLess(time.monotonic() - start, 1)

    def test_key_file_symlink_and_permissions(self):
        self.stop(self.launch(provision=True))
        path = self.directory / "host-key.bin"
        path.chmod(0o644)
        self.launch(ready=False)
        path.chmod(0o600)
        path.rename(self.directory / "saved-key")
        path.symlink_to(self.directory / "saved-key")
        self.launch(ready=False)

    def test_pid_cannot_replace_writer_lock(self):
        args = [str(DAEMON), "--host-tpm", f"tcp:127.0.0.1:{PORT}",
                "--state-dir", str(self.directory), "--guest-id", "guest-a",
                "--socket", f"{self.directory}/backend.sock", "--nv-index", hex(self.index),
                "--pid-file", f"{self.directory}/./writer.lock", "--provision", "yes"]
        process = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
        self.assertEqual(process.returncode, 2)
        self.assertIn(b"PID file must not replace", process.stdout)
        self.assertFalse((self.directory / "writer.lock").exists())
        self.assertFalse((self.directory / "permanent.bin").exists())


if __name__ == "__main__":
    unittest.main()
