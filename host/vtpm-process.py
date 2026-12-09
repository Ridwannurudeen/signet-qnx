#!/usr/bin/env python3
import argparse
import contextlib
import ctypes
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time


def descriptor_pid(fd):
    fields = [line for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
              if re.match(r"\s*Pid\b", line)]
    match = re.fullmatch(r"Pid:[ \t]+(-1|[1-9][0-9]*)", fields[0]) if len(fields) == 1 else None
    if match is None:
        raise ValueError("cannot establish departed process identity")
    return int(match[1])


class Process:
    def __init__(self, stack, pid, executable, command, disk):
        self.pid = pid
        self.fd = os.pidfd_open(pid)
        stack.callback(os.close, self.fd)
        self.executable = executable
        self.command = command
        self.disk = disk
        self.proc = Path("/proc") / str(pid)
        self.pending = None

    def exited(self, timeout=0):
        poll = select.poll()
        poll.register(self.fd, select.POLLIN)
        events = poll.poll(int(timeout * 1000))
        if any(flags & (select.POLLERR | select.POLLNVAL) for _, flags in events):
            raise ValueError("cannot establish owned process exit")
        return any(flags & (select.POLLIN | select.POLLHUP) for _, flags in events)

    def check(self):
        if self.exited():
            return False
        if self.pending is not None:
            return None
        if self.disk:
            path, identity = self.disk
            if not os.path.samestat(identity, path.stat()):
                raise ValueError("owned process disk does not match allocation")
        try:
            if not os.path.samestat(self.executable, (self.proc / "exe").stat()):
                raise ValueError("owned process executable changed")
            command = (self.proc / "cmdline").read_bytes()
            if not command:
                self.pending = ValueError("owned process command changed")
            elif command != self.command:
                raise ValueError("owned process command changed")
            if self.pending is None and self.disk:
                held = False
                missing = None
                for fd in (self.proc / "fd").iterdir():
                    try:
                        held = held or os.path.samestat(identity, fd.stat())
                    except FileNotFoundError as error:
                        missing = missing or error
                if not held:
                    self.pending = missing or ValueError("owned process disk does not match allocation")
        except FileNotFoundError as error:
            self.pending = error
        if self.exited():
            return False
        return None if self.pending is not None else True

    def stop(self):
        verified = self.check()
        if verified is None:
            return False
        if verified:
            try:
                signal.pidfd_send_signal(self.fd, signal.SIGTERM)
            except ProcessLookupError as error:
                if not self.exited():
                    self.pending = error
                    return False
        return True


class Pidfile:
    def __init__(self, stack, path, process):
        self.path = path
        self.process = process
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        self.fd = fd
        self.identity = os.fstat(fd)
        self.content = os.pread(fd, 32, 0)
        if not stat.S_ISREG(self.identity.st_mode) or not re.fullmatch(rb"[1-9][0-9]*\n?", self.content):
            raise ValueError("invalid daemon pidfile; retaining it")
        if int(self.content) != process.pid:
            raise ValueError("pidfile does not name owned daemon; retaining it")
        self.check()

    def check(self):
        try:
            current = self.path.lstat()
        except FileNotFoundError:
            if not self.process.exited():
                raise ValueError("owned pidfile disappeared before exit")
            return
        if not os.path.samestat(self.identity, current) or os.pread(self.fd, 32, 0) != self.content:
            raise ValueError("owned pidfile changed; retaining it")

    def check_removed(self):
        self.check()
        if os.path.lexists(self.path):
            raise ValueError("daemon left pidfile after exit; retaining it")


def supervise(path, command, timeout, diskpath):
    if os.path.lexists(path):
        raise ValueError("pidfile already exists; retaining it")
    # Adopt only this launcher's orphaned daemon children, never a pidfile's PID.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot own daemon descendants")
    with contextlib.ExitStack() as stack:
        stopping = False

        def request_stop(signum, frame):
            nonlocal stopping
            stopping = True

        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, request_stop)
            stack.callback(signal.signal, signum, previous)
        executable_fd = os.open(command[0], os.O_PATH)
        stack.callback(os.close, executable_fd)
        executable = os.fstat(executable_fd)
        raw = b"\0".join(os.fsencode(arg) for arg in command) + b"\0"
        disk = None
        if diskpath:
            diskfile = stack.enter_context(open(diskpath, "rb"))
            disk = (diskpath, os.fstat(diskfile.fileno()))
        launcher = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=sys.stderr)
        processes = {}
        pidfile = None
        process = None
        original = None
        status = 0
        supervisor = os.getpid()
        invalidated = set()
        dirty = False

        def live_processes():
            return {pid: owned for pid, owned in processes.items() if not owned.exited()}

        def pending_error():
            return next((owned.pending for owned in live_processes().values()
                         if owned.pending is not None), None)

        def pause(deadline):
            remaining = max(0, deadline - time.monotonic())
            select.select([owned.fd for owned in live_processes().values()], [], [], min(0.01, remaining))

        def discover(deadline):
            nonlocal invalidated, dirty
            previous = invalidated
            invalidated = set()
            dirty = False

            def invalidate(edge):
                nonlocal dirty
                invalidated.add(edge)
                dirty = dirty or edge not in previous

            errors = []
            parents = [None]
            visited = set()
            while parents:
                if time.monotonic() >= deadline:
                    errors.append(pending_error() or ValueError("owned descendant discovery timed out"))
                    break
                parent = parents.pop()
                if parent in visited:
                    continue
                visited.add(parent)
                try:
                    if parent is not None and parent.exited():
                        invalidate((parent, None))
                        continue
                    parent_pid = supervisor if parent is None else parent.pid
                    children = set()
                    for task in Path(f"/proc/{parent_pid}/task").iterdir():
                        if time.monotonic() >= deadline:
                            errors.append(pending_error() or ValueError("owned descendant discovery timed out"))
                            return errors
                        try:
                            children.update((task / "children").read_text().split())
                        except FileNotFoundError:
                            continue
                    if parent is not None and parent.exited():
                        invalidate((parent, None))
                        continue
                except FileNotFoundError:
                    invalidate((parent, None))
                    continue
                except OSError as error:
                    errors.append(error)
                    continue
                for child in children:
                    if time.monotonic() >= deadline:
                        errors.append(pending_error() or ValueError("owned descendant discovery timed out"))
                        return errors
                    pid = int(child)
                    try:
                        if pid not in processes:
                            with contextlib.ExitStack() as provisional:
                                candidate = Process(provisional, pid, executable, raw, None)
                                try:
                                    record = Path(f"/proc/{pid}/status").read_text()
                                except FileNotFoundError:
                                    if candidate.exited() and descriptor_pid(candidate.fd) == -1:
                                        invalidate((parent, pid))
                                        continue
                                    raise
                                if candidate.exited():
                                    bound = descriptor_pid(candidate.fd)
                                    if bound == -1:
                                        invalidate((parent, pid))
                                        continue
                                    if bound != pid:
                                        raise ValueError("departed process descriptor identity changed")
                                fields = [line for line in record.splitlines()
                                          if re.match(r"\s*PPid\b", line)]
                                match = re.fullmatch(r"PPid:[ \t]+([1-9][0-9]*)", fields[0]) if len(fields) == 1 else None
                                if match is None:
                                    raise ValueError("cannot establish descendant parent identity")
                                ppid = int(match[1])
                                if ppid != supervisor and (parent is None or ppid != parent.pid or parent.exited()):
                                    invalidate((parent, pid))
                                    continue
                                stack.enter_context(provisional.pop_all())
                                processes[pid] = candidate
                        owned = processes[pid]
                        if owned.check() is not False:
                            parents.append(owned)
                    except ProcessLookupError:
                        invalidate((parent, pid))
                        continue
                    except (OSError, ValueError) as error:
                        errors.append(error)
            return errors

        def reap(errors):
            changed = False
            launcher.poll()
            for pid, owned in list(processes.items()):
                try:
                    if not owned.exited():
                        continue
                    if owned is original:
                        if launcher.returncode is None:
                            continue
                    else:
                        try:
                            result = os.waitid(os.P_PIDFD, owned.fd, os.WEXITED | os.WNOHANG)
                        except ChildProcessError:
                            bound = descriptor_pid(owned.fd)
                            if bound == pid:
                                # Keep this stable binding for a nested zombie's later adoption.
                                owned.pending = None
                                continue
                            if bound != -1:
                                raise ValueError("departed process descriptor identity changed")
                        else:
                            if result is None:
                                continue
                            if result.si_pid != pid or result.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                                raise ValueError("unexpected descriptor exit record")
                    del processes[pid]
                    changed = True
                except (OSError, ValueError) as error:
                    errors.append(error)
            return changed

        try:
            deadline = time.monotonic() + timeout
            original = Process(stack, launcher.pid, executable, raw, None)
            processes[original.pid] = original
            while True:
                if stopping:
                    raise ValueError("supervisor interrupted")
                if time.monotonic() >= deadline:
                    raise pending_error() or ValueError("daemon launcher did not exit")
                errors = discover(deadline)
                if errors:
                    raise errors[0]
                changed = reap(errors) or dirty
                if errors:
                    raise errors[0]
                if launcher.poll() is not None:
                    errors = discover(deadline)
                    if errors:
                        raise errors[0]
                    changed = reap(errors) or changed or dirty
                    if errors:
                        raise errors[0]
                    if pending_error() is None and not changed:
                        break
                pause(deadline)
            daemons = [owned for owned in processes.values()
                       if owned is not original and not owned.exited()]
            if len(daemons) != 1:
                raise ValueError("launcher did not leave exactly one owned daemon")
            process = daemons[0]
            while not os.path.lexists(path) and not process.exited():
                if stopping:
                    raise ValueError("supervisor interrupted")
                if time.monotonic() >= deadline:
                    raise ValueError("owned daemon did not create pidfile")
                pause(deadline)
            pidfile = Pidfile(stack, path, process)
            if launcher.returncode:
                raise ValueError("daemon launcher failed")
            process.disk = disk
            while process.check() is not False:
                errors = discover(deadline)
                if errors:
                    raise errors[0]
                changed = reap(errors) or dirty
                if errors:
                    raise errors[0]
                if changed:
                    continue
                error = pending_error()
                if error is None:
                    break
                if time.monotonic() >= deadline:
                    raise error
                if stopping:
                    raise ValueError("supervisor interrupted")
                pause(deadline)
            if process.exited():
                raise ValueError("owned daemon exited before readiness")
            if sum(not owned.exited() for owned in processes.values()) != 1:
                raise ValueError("launcher did not leave exactly one owned daemon")
            if stopping:
                raise ValueError("supervisor interrupted")
            peer_stopping = False
            print("ready", flush=True)

            def shutdown_gate():
                if not peer_stopping:
                    raise ValueError("owned daemon exited before shutdown")
                result = os.waitid(os.P_PIDFD, process.fd,
                                   os.WEXITED | os.WNOWAIT | os.WNOHANG)
                if result is None:
                    raise ValueError("cannot establish owned daemon exit status")
                if (result.si_pid != process.pid
                        or result.si_code != os.CLD_EXITED
                        or result.si_status != 0):
                    raise ValueError("owned daemon did not exit cleanly")

            while not stopping:
                readable, _, _ = select.select([sys.stdin, process.fd], [], [], 0.1)
                if sys.stdin in readable:
                    byte = sys.stdin.buffer.read1(1)
                    if byte == b"p" and not peer_stopping:
                        peer_stopping = True
                    elif byte not in (b"", b"s"):
                        raise ValueError("invalid supervisor command")
                    else:
                        # A peer-stopped daemon removes its pidfile before it exits.
                        # If "s" lands in that window, wait for the exit inside the
                        # bound so the finally-block pidfile check sees a departed
                        # process, then apply the shutdown gate as usual.
                        if process.exited(timeout if peer_stopping and not os.path.lexists(path) else 0):
                            shutdown_gate()
                        break
                if process.fd in readable:
                    # Any caller whose peer stops the daemon during its own
                    # teardown (the QEMU peer in general, and its -tpmdev
                    # emulator backend) may see the daemon exit just before the
                    # "s" shutdown command arrives.  Accept that exit as a normal
                    # stop only after the peer announced it was stopping ("p"),
                    # and only when the daemon exited cleanly with status 0; a
                    # signal death or a non-zero exit is still a failure.  An
                    # exit with no prior "p" is still premature.
                    shutdown_gate()
                    while not stopping:
                        ready, _, _ = select.select([sys.stdin], [], [], 0.1)
                        if not ready:
                            continue
                        if sys.stdin.buffer.read1(1) not in (b"", b"s"):
                            raise ValueError("invalid supervisor command")
                        break
                    break
            if stopping:
                raise ValueError("supervisor interrupted")
        except (OSError, ValueError) as error:
            print(f"vtpm-process: {error}", file=sys.stderr)
            status = 1
        finally:
            deadline = time.monotonic() + timeout
            refused = set()
            signaled = set()
            if pidfile:
                try:
                    pidfile.check()
                except (OSError, ValueError) as error:
                    print(f"vtpm-process: {error}", file=sys.stderr)
                    status = 1
                    refused.add(process)
            while True:
                errors = discover(deadline)
                for error in errors:
                    print(f"vtpm-process: {error}", file=sys.stderr)
                    status = 1
                for owned in live_processes().values():
                    if time.monotonic() >= deadline:
                        break
                    if owned in refused or owned in signaled:
                        continue
                    try:
                        if owned.stop():
                            signaled.add(owned)
                    except (OSError, ValueError) as error:
                        print(f"vtpm-process: {error}", file=sys.stderr)
                        status = 1
                        refused.add(owned)
                errors = []
                changed = reap(errors) or dirty
                for error in errors:
                    print(f"vtpm-process: {error}", file=sys.stderr)
                    status = 1
                if not any(owned not in refused for owned in live_processes().values()):
                    # Reaping a launcher can expose further adopted descendants.
                    errors = discover(deadline)
                    changed = reap(errors) or changed or dirty
                    for error in errors:
                        print(f"vtpm-process: {error}", file=sys.stderr)
                        status = 1
                    if not changed and not any(owned not in refused for owned in live_processes().values()):
                        break
                if time.monotonic() >= deadline:
                    error = pending_error() or "owned process did not exit; retaining pidfile"
                    print(f"vtpm-process: {error}", file=sys.stderr)
                    status = 1
                    break
                pause(deadline)
            if pidfile and process.exited():
                try:
                    pidfile.check_removed()
                except (OSError, ValueError) as error:
                    print(f"vtpm-process: {error}", file=sys.stderr)
                    status = 1
        return status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--disk", type=Path)
    parser.add_argument("pidfile", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or not 0 < args.timeout <= 10:
        parser.error("a command and a timeout in (0, 10] are required")
    try:
        return supervise(args.pidfile, command, args.timeout, args.disk)
    except (OSError, ValueError) as error:
        print(f"vtpm-process: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
