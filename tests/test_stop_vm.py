import importlib.util
import io
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("stop_vm", REPO / "host/stop-vm.py")
STOP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STOP)


class StopScriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.vm = self.root / "vm"
        (self.vm / "output").mkdir(parents=True)
        self.log = self.root / "actions"
        setup = self.root / "bash-env"
        setup.write_text(
            'kill() { printf "signal %s\\n" "$*" >> "$STOP_TEST_LOG"; '
            '[ "$1" = -0 ]; }\n'
            'ssh() { printf "ssh\\n" >> "$STOP_TEST_LOG"; }\n'
            'sleep() { :; }\n'
        )
        self.env = dict(
            os.environ,
            SIGNET_VM=str(self.vm),
            SIGNET_PORT="2232",
            BASH_ENV=str(setup),
            STOP_TEST_LOG=str(self.log),
            PYTHONPATH=str(self.root),
        )
        (self.root / "sitecustomize.py").write_text(
            "import os, signal, subprocess\n"
            "def missing(pid, flags=0):\n"
            "    raise ProcessLookupError('mock process is absent')\n"
            "def forbidden(*args, **kwargs):\n"
            "    with open(os.environ['STOP_TEST_LOG'], 'a') as log:\n"
            "        log.write('unexpected SSH or signal\\n')\n"
            "    raise AssertionError('SSH and signals are mocked')\n"
            "os.pidfd_open = missing\n"
            "os.kill = signal.pidfd_send_signal = subprocess.run = forbidden\n"
        )

    def run_stop(self):
        return subprocess.run(
            ["bash", str(REPO / "host/stop-vm.sh")],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_invalid_pid_never_uses_ssh_or_signals(self):
        for pid in ("0", "-1", "nonnumeric", "12\n34", ""):
            with self.subTest(pid=pid):
                self.log.unlink(missing_ok=True)
                (self.vm / "output/qemu.pid").write_text(pid)
                result = self.run_stop()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.log.exists(), self.log.read_text() if self.log.exists() else "")

    def test_unowned_pid_never_uses_ssh_or_signals(self):
        (self.vm / "output/qemu.pid").write_text("999999\n")
        result = self.run_stop()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists(), self.log.read_text() if self.log.exists() else "")


class StopIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.vm = self.root / "vm"
        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.vm / "output").mkdir(parents=True)
        (self.vm / "tpm").mkdir()
        self.disk = self.vm / "output/disk-qemu.vmdk"
        self.disk.write_bytes(b"allocated disk")
        self.qemu = self.root / "qemu-system-x86_64"
        self.swtpm = self.root / "swtpm"
        self.qemu.write_bytes(b"qemu executable")
        self.swtpm.write_bytes(b"swtpm executable")
        self.pidfiles = {
            101: self.vm / "output/qemu.pid",
            102: self.vm / "tpm/swtpm.pid",
        }
        self.args = {
            101: [str(self.qemu), "-daemonize", "-pidfile", "output/qemu.pid",
                  "-drive", "file=output/disk-qemu.vmdk,if=none,id=drv0",
                  "-chardev", f"socket,id=chrtpm,path={self.vm}/tpm/swtpm.sock",
                  "-netdev", "user,id=net0,hostfwd=tcp:127.0.0.1:2232-:22",
                  "-tpmdev", "emulator,id=tpm0,chardev=chrtpm"],
            102: [str(self.swtpm), "socket", "--tpm2", "--tpmstate", f"dir={self.vm}/tpm",
                  "--ctrl", f"type=unixio,path={self.vm}/tpm/swtpm.sock", "--pid",
                  f"file={self.pidfiles[102]}", "--terminate", "--daemon"],
        }
        for pid, executable in ((101, self.qemu), (102, self.swtpm)):
            self.pidfiles[pid].write_text(f"{pid}\n")
            target = self.proc / str(pid)
            (target / "fd").mkdir(parents=True)
            (target / "exe").symlink_to(executable)
            # Real QEMU daemon cwd is /; the held disk, not cwd, binds the allocation.
            (target / "cwd").symlink_to("/")
            self.write_args(pid)
        (self.proc / "101/fd/7").symlink_to(self.disk)
        self.exits = {101: False, 102: False}
        self.handles = {}
        self.auto_unlink = True
        self.exit_on_signal = True
        self.exit_on_wait = set()
        self.during_sync = None
        self.poll_events = None

        def fake_path(value):
            return self.proc if value == "/proc" else Path(value)

        path_mock = self.enterContext(patch.object(STOP, "Path", side_effect=fake_path))
        path_mock.home.return_value = self.root
        self.enterContext(patch.dict(os.environ, SIGNET_ARCH="x86_64", SIGNET_SWTPM=str(self.swtpm)))
        self.enterContext(patch.object(STOP.shutil, "which", return_value=str(self.qemu)))
        self.pidfd_open = self.enterContext(patch.object(STOP.os, "pidfd_open", side_effect=self.open_pidfd))
        self.enterContext(patch.object(STOP.select, "poll", side_effect=self.make_poll))
        self.send = self.enterContext(patch.object(STOP.signal, "pidfd_send_signal", side_effect=self.send_signal))
        self.ssh = self.enterContext(patch.object(STOP.subprocess, "run", side_effect=self.sync))
        self.kill = self.enterContext(patch.object(STOP.os, "kill", side_effect=AssertionError("numeric PID signal")))
        self.enterContext(patch("sys.stdout", new_callable=io.StringIO))

    def write_args(self, pid):
        (self.proc / str(pid) / "cmdline").write_bytes(b"\0".join(os.fsencode(arg) for arg in self.args[pid]) + b"\0")

    def open_pidfd(self, pid):
        if pid not in self.exits:
            raise ProcessLookupError("mock process is absent")
        fd = os.open(os.devnull, os.O_RDONLY)
        self.handles[fd] = pid
        return fd

    def make_poll(self):
        harness = self

        class Poll:
            def register(self, fd, event):
                self.fd = fd
                assert event == select.POLLIN

            def poll(self, timeout):
                pid = harness.handles[self.fd]
                if harness.poll_events is not None:
                    return [(self.fd, harness.poll_events)]
                if timeout and pid in harness.exit_on_wait:
                    harness.finish(pid)
                return [(self.fd, select.POLLIN)] if harness.exits[pid] else []

        return Poll()

    def finish(self, pid):
        self.exits[pid] = True
        if self.auto_unlink:
            self.pidfiles[pid].unlink(missing_ok=True)

    def send_signal(self, fd, sig):
        self.assertEqual(self.handles[fd], 101)
        self.assertEqual(sig, signal.SIGTERM)
        if self.exit_on_signal:
            self.finish(101)
            self.finish(102)

    def sync(self, args, **kwargs):
        self.assertEqual(args[0], "ssh")
        self.assertEqual(args[-1], "sync")
        self.assertEqual(kwargs["timeout"], 5)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        if self.during_sync:
            self.during_sync()
        return subprocess.CompletedProcess(args, 0)

    def stop(self):
        STOP.stop(str(self.vm), "2232")

    def assert_refuses_without_actions(self):
        with self.assertRaises((OSError, ValueError, OverflowError)):
            self.stop()
        self.ssh.assert_not_called()
        self.send.assert_not_called()
        self.kill.assert_not_called()

    def test_launcher_identity_and_auto_unlink_succeed_with_root_cwd(self):
        self.stop()
        self.ssh.assert_called_once()
        self.send.assert_called_once()
        self.assertTrue(all(not path.exists() for path in self.pidfiles.values()))

    def launcher_args(self, spelling, arch, legacy=False, empty_defaults=False):
        source = (REPO / "host/run-vm.sh").read_text().split('\nfor _ in $(seq 1 90); do')[0]
        if legacy:
            source = source.replace('VM=$(pwd -P)\n', '')
        source = source.replace('"$SWTPM" socket', 'capture swtpm "$SWTPM" socket')
        source = source.replace('"${QEMU[@]}" -daemonize', 'capture qemu "${QEMU[@]}" -daemonize')
        capture = self.root / "capture"
        capture.mkdir(exist_ok=True)
        (self.vm / "output/build").mkdir(exist_ok=True)
        (self.vm / "output/build/qemu_options").write_text("")
        for path in self.pidfiles.values():
            path.unlink(missing_ok=True)
        env = dict(os.environ, HOME=str(self.root), SIGNET_VM=spelling, SIGNET_PORT="2232",
                   SIGNET_ARCH=arch, SIGNET_BOOT_MODE="raw" if arch == "aarch64le" else "bios",
                   SIGNET_TPM_IF="tis", SIGNET_SWTPM=str(self.swtpm), CAPTURE=str(capture),
                   SIGNET_ARM_TOOLS=str(self.root / "aarch64-tools/root"))
        if empty_defaults:
            env.update(SIGNET_ARCH="" if arch == "x86_64" else arch,
                       SIGNET_ARM_TOOLS="", SIGNET_SWTPM="")
            swtpm = self.root / "signet-tools/prefix/bin/swtpm"
        else:
            swtpm = self.swtpm
        qemu = self.qemu if arch == "x86_64" else self.root / "aarch64-tools/root/usr/bin/qemu-system-aarch64"
        for path in (swtpm, qemu):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        script = 'cp() { :; }\nkill() { return 99; }\ncapture() { local kind=$1; shift; printf "%s\\0" "$@" > "$CAPTURE/$kind"; }\n' + source
        with subprocess.Popen(["bash", "-c", script], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
            output, error = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, output + error)
        for pid, name, executable in ((101, "qemu", qemu), (102, "swtpm", swtpm)):
            args = [os.fsdecode(arg) for arg in (capture / name).read_bytes().split(b"\0")[:-1]]
            if args[0] == "env":
                args = args[2:]
            self.args[pid] = args
            self.write_args(pid)
            exe = self.proc / str(pid) / "exe"
            exe.unlink()
            exe.symlink_to(executable)
            self.pidfiles[pid].write_text(f"{pid}\n")
            self.exits[pid] = False
        return env

    def test_launcher_alias_and_trailing_slash_allocations_stop(self):
        alias = self.root / "alias"
        alias.symlink_to(self.vm, target_is_directory=True)
        for arch in ("x86_64", "aarch64le"):
            for spelling in (str(alias), str(self.vm) + "/", str(alias) + "//"):
                for legacy in (False, True):
                    with self.subTest(arch=arch, spelling=spelling, legacy=legacy):
                        env = self.launcher_args(spelling, arch, legacy)
                        with patch.dict(os.environ, env):
                            STOP.stop(spelling if legacy else str(self.vm), "2232")
                        self.assertFalse(any(path.exists() for path in self.pidfiles.values()))

    def test_launcher_and_stopper_share_empty_environment_defaults(self):
        for arch in ("x86_64", "aarch64le"):
            with self.subTest(arch=arch):
                env = self.launcher_args(str(self.vm), arch, empty_defaults=True)
                with patch.dict(os.environ, env):
                    self.stop()
                self.assertFalse(any(path.exists() for path in self.pidfiles.values()))

    def test_launcher_canonicalizes_future_allocation_arguments(self):
        alias = self.root / "alias"
        alias.symlink_to(self.vm, target_is_directory=True)
        self.launcher_args(str(alias) + "//", "x86_64")
        self.assertIn(f"socket,id=chrtpm,path={self.vm}/tpm/swtpm.sock", self.args[101])
        self.assertIn(f"dir={self.vm}/tpm", self.args[102])

    def test_equivalent_path_arguments_do_not_accept_other_allocations(self):
        self.launcher_args(str(self.vm), "x86_64", legacy=True)
        other = self.root / "other"
        other.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(other, target_is_directory=True)
        index = self.args[101].index("-chardev") + 1
        self.args[101][index] = f"socket,id=chrtpm,path={alias}/tpm/swtpm.sock"
        self.write_args(101)
        self.assert_refuses_without_actions()

    def test_legacy_alias_does_not_allow_a_stale_bound_pid(self):
        alias = self.root / "alias"
        alias.symlink_to(self.vm, target_is_directory=True)
        self.launcher_args(str(alias) + "/", "x86_64", legacy=True)
        self.exits[101] = True
        self.assert_refuses_without_actions()

    def test_inconclusive_relative_allocation_path_refuses(self):
        index = self.args[101].index("-chardev") + 1
        self.args[101][index] = "socket,id=chrtpm,path=" + os.path.relpath(self.vm / "tpm/swtpm.sock")
        self.write_args(101)
        self.assert_refuses_without_actions()

    def test_wrong_qemu_executable_refuses(self):
        exe = self.proc / "101/exe"
        exe.unlink()
        exe.symlink_to(self.swtpm)
        self.assert_refuses_without_actions()

    def test_wrong_swtpm_executable_refuses_before_sync(self):
        exe = self.proc / "102/exe"
        exe.unlink()
        exe.symlink_to(self.qemu)
        self.assert_refuses_without_actions()

    def test_wrong_held_disk_refuses_despite_matching_relative_argv(self):
        wrong = self.root / "other-disk"
        wrong.write_bytes(b"other allocation")
        fd = self.proc / "101/fd/7"
        fd.unlink()
        fd.symlink_to(wrong)
        self.assert_refuses_without_actions()

    def test_wrong_allocation_argv_or_port_refuses(self):
        for pid, index in ((101, 8), (101, 10), (102, 5), (102, 7), (102, 9)):
            with self.subTest(pid=pid, index=index):
                original = self.args[pid][index]
                self.args[pid][index] = "other-allocation"
                self.write_args(pid)
                self.assert_refuses_without_actions()
                self.args[pid][index] = original
                self.write_args(pid)

    def test_stale_bound_pid_refuses_before_other_daemon_actions(self):
        for pid in (101, 102):
            with self.subTest(pid=pid):
                self.exits[pid] = True
                self.assert_refuses_without_actions()
                self.exits[pid] = False

    def test_pid_reuse_during_identity_check_refuses(self):
        original = STOP.os.path.samestat

        def reused(left, right):
            self.exits[101] = True
            return original(left, right)

        with patch.object(STOP.os.path, "samestat", side_effect=reused):
            self.assert_refuses_without_actions()

    def test_invalid_either_pid_refuses_before_any_action(self):
        for pid in (101, 102):
            for content in ("0", "-1", "1 2", "1\n2", "", "99999999999999999999999999999"):
                with self.subTest(pid=pid, content=content):
                    self.pidfiles[pid].write_text(content)
                    self.assert_refuses_without_actions()
                    self.pidfiles[pid].write_text(f"{pid}\n")

    def test_missing_either_pidfile_refuses_without_actions(self):
        for pid in (101, 102):
            with self.subTest(pid=pid):
                self.pidfiles[pid].unlink()
                self.assert_refuses_without_actions()
                self.pidfiles[pid].write_text(f"{pid}\n")

    def test_no_pidfiles_is_noop(self):
        for path in self.pidfiles.values():
            path.unlink()
        self.stop()
        self.pidfd_open.assert_not_called()
        self.ssh.assert_not_called()
        self.send.assert_not_called()

    def test_symlink_pidfile_refuses(self):
        target = self.root / "pid"
        target.write_text("101\n")
        self.pidfiles[101].unlink()
        self.pidfiles[101].symlink_to(target)
        self.assert_refuses_without_actions()

    def test_inconclusive_poll_refuses(self):
        self.poll_events = select.POLLNVAL
        self.assert_refuses_without_actions()

    def test_connected_stalled_sync_is_bounded_and_still_stops(self):
        def stalled():
            raise subprocess.TimeoutExpired("ssh", 5)

        self.during_sync = stalled
        self.stop()
        self.send.assert_called_once()

    def test_pidfile_replaced_during_sync_refuses_to_signal(self):
        def replace():
            replacement = self.root / "replacement"
            replacement.write_text("999\n")
            replacement.replace(self.pidfiles[101])

        self.during_sync = replace
        with self.assertRaisesRegex(ValueError, "pidfile changed"):
            self.stop()
        self.send.assert_not_called()
        self.assertEqual(self.pidfiles[101].read_text(), "999\n")

    def test_pidfile_content_changed_during_sync_refuses_to_signal(self):
        self.during_sync = lambda: self.pidfiles[102].write_text("999\n")
        with self.assertRaisesRegex(ValueError, "pidfile changed"):
            self.stop()
        self.send.assert_not_called()

    def test_executable_changed_during_sync_refuses_to_signal(self):
        def changed():
            exe = self.proc / "101/exe"
            exe.unlink()
            exe.symlink_to(self.swtpm)

        self.during_sync = changed
        with self.assertRaisesRegex(ValueError, "executable"):
            self.stop()
        self.send.assert_not_called()

    def test_disk_detached_during_sync_refuses_to_signal(self):
        self.during_sync = lambda: (self.proc / "101/fd/7").unlink()
        with self.assertRaisesRegex(ValueError, "allocation"):
            self.stop()
        self.send.assert_not_called()

    def test_duplicate_allocation_option_refuses(self):
        self.args[101] += ["-pidfile", "other/qemu.pid"]
        self.write_args(101)
        self.assert_refuses_without_actions()

    def test_firmware_drives_do_not_break_launcher_validation(self):
        self.args[101] += ["-drive", "if=pflash,format=raw,readonly=on,file=/firmware/code.fd",
                           "-drive", "if=pflash,format=raw,file=output/firmware-vars.fd"]
        self.write_args(101)
        self.stop()
        self.send.assert_called_once()

    def test_arm_launcher_executable_succeeds(self):
        tools = self.root / "arm-tools"
        executable = tools / "usr/bin/qemu-system-aarch64"
        executable.parent.mkdir(parents=True)
        executable.write_bytes(b"arm qemu executable")
        exe = self.proc / "101/exe"
        exe.unlink()
        exe.symlink_to(executable)
        self.args[101][0] = str(executable)
        self.write_args(101)
        with patch.dict(os.environ, SIGNET_ARCH="aarch64le", SIGNET_ARM_TOOLS=str(tools)):
            self.stop()
        self.send.assert_called_once()

    def test_pid_exit_during_signal_uses_retained_pidfd(self):
        def race(fd, sig):
            self.assertEqual(self.handles[fd], 101)
            self.assertEqual(sig, signal.SIGTERM)
            self.finish(101)
            self.finish(102)
            raise ProcessLookupError("bound process exited before signal")

        self.send.side_effect = race
        self.stop()
        self.kill.assert_not_called()

    def test_late_pidfile_after_initial_absence_refuses(self):
        for path in self.pidfiles.values():
            path.unlink()
        original = STOP.os.path.lexists

        def late(path):
            self.pidfiles[101].write_text("999\n")
            return original(path)

        with patch.object(STOP.os.path, "lexists", side_effect=late):
            self.assert_refuses_without_actions()
        self.pidfd_open.assert_not_called()

    def test_nonregular_pidfile_refuses_before_pidfd(self):
        self.pidfiles[101].unlink()
        os.mkfifo(self.pidfiles[101])
        self.assert_refuses_without_actions()
        self.pidfd_open.assert_not_called()

    def test_pidfile_disappears_while_live_refuses_to_signal(self):
        self.during_sync = lambda: self.pidfiles[101].unlink()
        with self.assertRaisesRegex(ValueError, "disappeared before exit"):
            self.stop()
        self.send.assert_not_called()

    def test_auto_unlink_during_sync_needs_bound_exit_proof(self):
        def exit_during_sync():
            self.finish(101)
            self.finish(102)

        self.during_sync = exit_during_sync
        self.stop()
        self.send.assert_not_called()

    def test_pid_reused_after_sync_is_never_signalled(self):
        def reuse():
            self.exits[101] = True
            self.finish(102)
            # A process can reuse this number; the retained pidfd remains exited.
            self.args[101] = [str(self.swtpm)]
            self.write_args(101)

        self.during_sync = reuse
        with self.assertRaisesRegex(ValueError, "pidfile remains"):
            self.stop()
        self.send.assert_not_called()

    def test_pidfile_remaining_after_bound_exit_is_retained(self):
        self.auto_unlink = False
        with self.assertRaisesRegex(ValueError, "pidfile remains"):
            self.stop()
        self.assertTrue(all(path.exists() for path in self.pidfiles.values()))

    def test_late_replacement_after_exit_is_retained(self):
        original = self.send_signal

        def late(fd, sig):
            original(fd, sig)
            self.pidfiles[102].write_text("999\n")

        self.send.side_effect = late
        with self.assertRaisesRegex(ValueError, "pidfile changed"):
            self.stop()
        self.assertEqual(self.pidfiles[102].read_text(), "999\n")

    def test_qemu_timeout_retains_pidfiles(self):
        self.exit_on_signal = False
        with self.assertRaisesRegex(ValueError, "qemu 101 did not exit"):
            self.stop()
        self.assertTrue(all(path.exists() for path in self.pidfiles.values()))

    def test_swtpm_timeout_retains_its_pidfile(self):
        self.send.side_effect = lambda fd, sig: self.finish(101)
        with self.assertRaisesRegex(ValueError, "swtpm 102 did not exit"):
            self.stop()
        self.assertTrue(self.pidfiles[102].exists())

    def test_swtpm_exit_wait_accepts_daemon_unlink(self):
        self.send.side_effect = lambda fd, sig: self.finish(101)
        self.exit_on_wait.add(102)
        self.stop()
        self.assertFalse(self.pidfiles[102].exists())

    def test_failed_pidfd_signal_retains_pidfiles(self):
        self.send.side_effect = PermissionError("mock signal denied")
        with self.assertRaises(PermissionError):
            self.stop()
        self.assertTrue(all(path.exists() for path in self.pidfiles.values()))


if __name__ == "__main__":
    unittest.main()
