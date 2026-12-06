#!/usr/bin/env python3
import contextlib
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys


def option(args, flag, value, path_keys=()):
    if flag != "-drive" and args.count(flag) != 1:
        return False
    expected = value.split(",")
    for left, right in zip(args, args[1:]):
        parts = right.split(",")
        if left != flag or len(parts) != len(expected):
            continue
        for actual, wanted in zip(parts, expected):
            key, _, path = wanted.partition("=")
            if key in path_keys:
                prefix = key + "="
                if not actual.startswith(prefix + "/") or Path(actual[len(prefix):]).resolve() != Path(path).resolve():
                    break
            elif actual != wanted:
                break
        else:
            return True
    return False


class Process:
    def __init__(self, stack, path, executable, vm, port, kind):
        self.path = path
        self.kind = kind
        self.file = stack.enter_context(open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"))
        self.identity = os.fstat(self.file.fileno())
        if not stat.S_ISREG(self.identity.st_mode):
            raise ValueError(f"invalid {kind} pidfile: {path}")
        self.content = self.file.read(32)
        if not re.fullmatch(rb"[1-9][0-9]*\n?", self.content):
            raise ValueError(f"invalid {kind} pidfile: {path}")
        self.pid = int(self.content)
        self.pidfd = os.pidfd_open(self.pid)
        stack.callback(os.close, self.pidfd)
        self.poll = select.poll()
        self.poll.register(self.pidfd, select.POLLIN)
        if self.exited():
            raise ValueError(f"stale {kind} pidfile: {path}")
        self.proc = Path("/proc") / str(self.pid)
        if executable is None:
            raise ValueError(f"cannot locate {kind} launcher executable")
        expected_fd = os.open(executable, os.O_PATH)
        stack.callback(os.close, expected_fd)
        actual_fd = os.open(self.proc / "exe", os.O_PATH)
        stack.callback(os.close, actual_fd)
        self.executable = os.fstat(expected_fd)
        actual = os.fstat(actual_fd)
        if not os.path.samestat(self.executable, actual):
            raise ValueError(f"{kind} executable does not match launcher")
        raw = (self.proc / "cmdline").read_bytes()
        self.command = raw
        if not raw.endswith(b"\0"):
            raise ValueError(f"unreadable {kind} command line")
        args = [os.fsdecode(arg) for arg in raw[:-1].split(b"\0")]
        if kind == "qemu":
            valid = (
                "-daemonize" in args
                and option(args, "-pidfile", "output/qemu.pid")
                and option(args, "-drive", "file=output/disk-qemu.vmdk,if=none,id=drv0")
                and option(args, "-chardev", f"socket,id=chrtpm,path={vm}/tpm/swtpm.sock", ("path",))
                and option(args, "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22")
                and option(args, "-tpmdev", "emulator,id=tpm0,chardev=chrtpm")
            )
            self.diskpath = vm / "output/disk-qemu.vmdk"
            disk = stack.enter_context(open(self.diskpath, "rb"))
            self.disk = os.fstat(disk.fileno())
        else:
            valid = (
                len(args) > 1 and args[1] == "socket"
                and all(flag in args for flag in ("--tpm2", "--terminate", "--daemon"))
                and option(args, "--tpmstate", f"dir={vm}/tpm", ("dir",))
                and option(args, "--ctrl", f"type=unixio,path={vm}/tpm/swtpm.sock", ("path",))
                and option(args, "--pid", f"file={path}", ("file",))
            )
        if not valid or self.exited():
            raise ValueError(f"{kind} process does not match allocation")
        self.check_identity()
        self.check_pidfile()

    def check_identity(self):
        if self.exited():
            return
        if not os.path.samestat(self.executable, (self.proc / "exe").stat()):
            raise ValueError(f"{self.kind} executable changed")
        if (self.proc / "cmdline").read_bytes() != self.command:
            raise ValueError(f"{self.kind} command line changed")
        if self.kind == "qemu":
            held = False
            for fd in (self.proc / "fd").iterdir():
                try:
                    held = held or os.path.samestat(self.disk, fd.stat())
                except FileNotFoundError:
                    # Unrelated transient descriptors may close while enumerating.
                    continue
            if not held or not os.path.samestat(self.disk, self.diskpath.stat()):
                raise ValueError("qemu disk does not match allocation")
        if self.exited():
            raise ValueError(f"{self.kind} exited during identity validation")

    def exited(self, timeout=0):
        events = self.poll.poll(timeout)
        if any(flags & (select.POLLERR | select.POLLNVAL) for _, flags in events):
            raise ValueError(f"cannot establish {self.kind} exit")
        return any(flags & (select.POLLIN | select.POLLHUP) for _, flags in events)

    def check_pidfile(self):
        try:
            current = self.path.lstat()
        except FileNotFoundError:
            # Daemons unlink their pidfiles on exit, possibly just before pidfd readiness.
            if not self.exited(10000):
                raise ValueError(f"{self.kind} pidfile disappeared before exit")
            return
        if not os.path.samestat(self.identity, current) or os.pread(self.file.fileno(), 32, 0) != self.content:
            raise ValueError(f"{self.kind} pidfile changed; retaining it")


def stop(vm, port):
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        raise ValueError("invalid SSH port")
    vm = Path(vm).resolve()
    arch = os.environ.get("SIGNET_ARCH") or "x86_64"
    if arch == "x86_64":
        qemu_exe = shutil.which("qemu-system-x86_64")
    elif arch == "aarch64le":
        qemu_exe = str(Path(os.environ.get("SIGNET_ARM_TOOLS") or Path.home() / "aarch64-tools/root") / "usr/bin/qemu-system-aarch64")
    else:
        raise ValueError("unsupported SIGNET_ARCH")
    swtpm_exe = os.environ.get("SIGNET_SWTPM") or str(Path.home() / "signet-tools/prefix/bin/swtpm")
    with contextlib.ExitStack() as stack:
        processes = []
        absent = []
        for kind, path, executable in (
            ("qemu", vm / "output/qemu.pid", qemu_exe),
            ("swtpm", vm / "tpm/swtpm.pid", swtpm_exe),
        ):
            try:
                path.lstat()
            except FileNotFoundError:
                absent.append(path)
                continue
            processes.append(Process(stack, path, executable, vm, port, kind))

        if processes and absent:
            raise ValueError("incomplete daemon pidfiles; refusing to stop allocation")

        def check_pidfiles():
            for path in absent:
                if os.path.lexists(path):
                    raise ValueError(f"new pidfile appeared: {path}")
            for process in processes:
                process.check_pidfile()
                process.check_identity()

        check_pidfiles()
        for process in processes:
            if process.kind == "qemu" and not process.exited():
                try:
                    ssh_cmd = ["ssh"]
                    key = os.environ.get("SIGNET_SSH_KEY")
                    if key:
                        ssh_cmd += ["-i", key, "-o", "IdentitiesOnly=yes"]
                    ssh_cmd += ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                                "-o", "ConnectTimeout=5", "-p", port, "root@127.0.0.1", "sync"]
                    subprocess.run(
                        ssh_cmd,
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=5, check=False,
                    )
                except (subprocess.TimeoutExpired, FileNotFoundError):
                    # Sync is best effort; the complete connected command is bounded.
                    pass
                check_pidfiles()
                if not process.exited():
                    try:
                        signal.pidfd_send_signal(process.pidfd, signal.SIGTERM)
                    except ProcessLookupError:
                        if not process.exited():
                            raise
            if not process.exited(10000):
                raise ValueError(f"{process.kind} {process.pid} did not exit; retaining its pidfile")
        check_pidfiles()
        for process in processes:
            if os.path.lexists(process.path):
                raise ValueError(f"{process.kind} exited but its pidfile remains; retaining it")
            print(f"stopped {process.kind} {process.pid}")


def main():
    try:
        stop(sys.argv[1], sys.argv[2])
    except (OSError, ValueError, OverflowError) as error:
        print(f"signet-stop: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
