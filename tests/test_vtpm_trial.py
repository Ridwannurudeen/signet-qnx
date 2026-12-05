from pathlib import Path
import subprocess
import tempfile
import unittest


class ChildExitTests(unittest.TestCase):
    def stop_child(self, status, alive=True, expected=143):
        script = (Path(__file__).resolve().parents[1] / "host/vtpm-trial.sh").read_text()
        function = script.split("stop_child() {", 1)[1].split("\ncleanup() {", 1)[0]
        command = "stop_child() {" + function
        command += f"\nkill() {{ return {0 if alive else 1}; }}"
        command += f"\nwait() {{ return {status}; }}"
        command += f"\nstop_child 123 {expected}\n"
        return subprocess.run(["sh", "-c", command], capture_output=True).returncode

    def test_requested_qvm_termination_is_accepted(self):
        self.assertEqual(self.stop_child(3, expected=3), 0)

    def test_unexpected_qvm_exit_is_rejected(self):
        self.assertNotEqual(self.stop_child(3, alive=False, expected=3), 0)
        self.assertNotEqual(self.stop_child(6, expected=3), 0)

    def test_other_children_still_reject_qvm_status(self):
        self.assertNotEqual(self.stop_child(3), 0)
        self.assertEqual(self.stop_child(143), 0)
        self.assertEqual(self.stop_child(0, alive=False), 0)

    def test_failed_stop_is_not_repeated_by_cleanup(self):
        script = (Path(__file__).resolve().parents[1] / "host/vtpm-trial.sh").read_text()
        setup = script.split("start_daemon() {", 1)[0]
        lines = script.splitlines()
        for i, line in enumerate(lines):
            if not (line.strip().startswith('stop_child "$qvm_pid"') or
                    line.strip() == "stop_daemon || exit 1"):
                continue
            child = "qvm_pid" if "$qvm_pid" in line else "daemon_pid"
            with self.subTest(line=i + 1):
                command = setup + '\nkill() { return 0; }\nwait() { echo waited; return 6; }\n'
                command += f"{child}=123\n{line}\n{lines[i + 1]}\n"
                result = subprocess.run(["sh", "-c", command, "trial", "0"], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"waited\n")

    def rejection(self, message, expected, status=1):
        script = (Path(__file__).resolve().parents[1] / "host/vtpm-trial.sh").read_text()
        function = script.split("reject_state() {", 1)[1].split('\nif [ "$stage"', 1)[0]
        function = "reject_state() {" + function.replace("/data/vtpmd", "fake_vtpmd")
        with tempfile.TemporaryDirectory() as directory:
            command = "set -eu\n" + function
            command += '\nkill() { return 1; }\nsleep() { :; }\n'
            command += f'fake_vtpmd() {{ printf "%s\\n" "$1"; return {status}; }}\n'
            command = command.replace('fake_vtpmd --host-tpm', 'fake_vtpmd "$MESSAGE" --host-tpm')
            command += '\nreject_state guest "$1" "$1/log" "$2"\n'
            result = subprocess.run(
                ["sh", "-c", command, "trial", directory, expected],
                env={"MESSAGE": message}, capture_output=True, timeout=5)
            return result.returncode

    def test_state_rejection_requires_expected_cause(self):
        causes = ("state authentication failed", "state epoch mismatch", "state missing")
        for cause in causes:
            with self.subTest(cause=cause):
                self.assertEqual(self.rejection(f"vtpmd: {cause}", cause), 0)
                self.assertNotEqual(self.rejection(f"vtpmd: {cause}", cause, status=2), 0)
        self.assertNotEqual(self.rejection("vtpmd: state epoch mismatch", "state missing"), 0)

    def test_unrelated_failure_cannot_prove_state_rejection(self):
        for message in ("vtpmd: host TPM connection failed",
                        "vtpmd: host key, epoch or authenticated state validation failed"):
            with self.subTest(message=message):
                self.assertNotEqual(self.rejection(message, "state missing"), 0)
        for cause in ("state crypto setup failed", "state format validation failed",
                      "state allocation failed"):
            with self.subTest(cause=cause):
                self.assertNotEqual(self.rejection(f"vtpmd: {cause}", "state authentication failed"), 0)

    def test_state_rejection_forbids_listener(self):
        self.assertNotEqual(self.rejection(
            "vtpmd: state missing\nvtpmd: listening on backend", "state missing"), 0)

    def recovery(self, accepts_host_failure=False, status=0, leftover=None):
        script = (Path(__file__).resolve().parents[1] / "host/vtpm-trial.sh").read_text()
        tail = script.split("echo 'Missing guest state rejected'", 1)[1].split("\nfi", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "vtpmd-guest-a").mkdir()
            command = script.split("start_daemon() {", 1)[0]
            command += '\ncp() { echo restored; }\ngrep() { return 0; }\n'
            command += f'reject_state() {{ return {0 if accepts_host_failure else 1}; }}\n'
            command += '''start_daemon() {
                echo restarted
                daemon_pid=123
                : > /data/vtpmd-guest-a/backend.sock
                : > /data/vtpmd.pid
            }
            kill() { return 0; }
            wait() {
                echo stopped
            '''
            if leftover != "socket":
                command += 'rm /data/vtpmd-guest-a/backend.sock\n'
            if leftover != "pid":
                command += 'rm /data/vtpmd.pid\n'
            command += f'return {status}; }}\n' + tail
            command = command.replace("/data", directory)
            result = subprocess.run(["sh", "-c", command, "trial", "0"],
                                    capture_output=True, timeout=5)
            return result

    def test_recovered_daemon_signal_exit_is_failure(self):
        result = self.recovery(status=143)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"Newest guest state recovered and stopped", result.stdout)
        self.assertEqual(result.stdout.splitlines().count(b"stopped"), 1)

    def test_recovered_daemon_must_remove_socket_and_pid(self):
        for leftover in ("socket", "pid"):
            with self.subTest(leftover=leftover):
                result = self.recovery(leftover=leftover)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"Newest guest state recovered and stopped", result.stdout)
                self.assertEqual(result.stdout.splitlines().count(b"stopped"), 1)

    def test_cleanup_preserves_primary_failure_status(self):
        script = (Path(__file__).resolve().parents[1] / "host/vtpm-trial.sh").read_text()
        command = script.split("start_daemon() {", 1)[0]
        command += '\nkill() { return 0; }\nwait() { echo waited; return 6; }\n'
        command += 'driver_pid=123\nexit 42\n'
        result = subprocess.run(["sh", "-c", command, "trial", "0"], capture_output=True)
        self.assertEqual(result.returncode, 42)
        self.assertEqual(result.stdout, b"waited\n")

    def test_newest_state_restarts_and_stops_after_all_rejections(self):
        result = self.recovery()
        self.assertEqual(result.returncode, 0)
        rows = result.stdout.splitlines()
        self.assertEqual(rows.count(b"restored"), 1)
        self.assertEqual(rows.count(b"restarted"), 1)
        self.assertEqual(rows.count(b"stopped"), 1)
        self.assertLess(rows.index(b"restored"), rows.index(b"restarted"))
        self.assertLess(rows.index(b"restarted"), rows.index(b"stopped"))

    def test_host_failure_control_cannot_be_accepted(self):
        result = self.recovery(accepts_host_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"restarted", result.stdout)


if __name__ == "__main__":
    unittest.main()
