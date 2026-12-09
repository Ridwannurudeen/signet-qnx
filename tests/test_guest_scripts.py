import hashlib
import json
import os
import shlex
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
STUB = r"""#!/usr/bin/python3
import json
import os
from pathlib import Path
import sys
import stat
import errno

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["SIGNET_TEST_LOG"], "a") as log:
    log.write(json.dumps([name, *args]) + "\n")
if name == "on":
    assert args[:2] == ["-T", "signet_controller_t"]
    assert stat.S_ISFIFO(os.fstat(0).st_mode)
    try:
        os.fstat(3)
    except OSError as error:
        assert error.errno == errno.EBADF
    else:
        raise AssertionError("unexpected key file descriptor")
    os.execv(str(Path(sys.argv[0]).with_name(args[2])), args[2:])
if name == "controller":
    assert args[-2:] == ["--key-fd", "0"]
    assert stat.S_ISFIFO(os.fstat(0).st_mode)
    key = b""
    while True:
        chunk = os.read(0, 64)
        if not chunk:
            break
        key += chunk
    os.close(0)
    assert len(key) == 32
    assert not list(Path(os.environ["SIGNET_TEST_SHMEM"]).glob("signet-unseal.*"))
    sys.exit(0)
if name.startswith("tpm2_") and os.environ.get("SIGNET_TEST_OBJECT_STATE"):
    path = Path(os.environ["SIGNET_TEST_OBJECT_STATE"])
    state = json.loads(path.read_text())
    state.setdefault("tctis", []).append(os.environ.get("TPM2TOOLS_TCTI"))
    state.setdefault("persistent", {})
    ledger = os.environ.get("SIGNET_TPM_HANDLES")
    if name == "tpm2_flushcontext" and any(arg in ("-t", "-l", "-s") for arg in args):
        state["other_client_handles"] = []
    elif name == "tpm2_flushcontext":
        for key in ("other_client_handles", "own_handles", "own_sessions"):
            state[key] = [handle for handle in state.get(key, []) if handle not in args]
        if ledger:
            with open(ledger, "a") as stream:
                stream.write("- " + args[0] + "\n")
    elif name in ("tpm2_createprimary", "tpm2_createek", "tpm2_createak", "tpm2_create", "tpm2_load") or (
        name == "tpm2_evictcontrol" and any(arg.endswith(".ctx") for arg in args)
    ):
        number = state.get("next_handle", 2)
        state["next_handle"] = number + 1
        handle = f"0x{0x80000000 + number:08x}"
        state.setdefault("own_handles", []).append(handle)
        if ledger:
            with open(ledger, "a") as stream:
                stream.write("+ " + handle + "\n")
    if name in ("tpm2_createek", "tpm2_createak", "tpm2_createpolicy", "tpm2_startauthsession"):
        handle = "0x03000000"
        state.setdefault("own_sessions", []).append(handle)
        if ledger:
            with open(ledger, "a") as stream:
                stream.write("+ " + handle + "\n")
    if name == "tpm2_evictcontrol":
        handle = args[-1]
        context = args[args.index("-c") + 1]
        if context.startswith("0x"):
            del state["persistent"][context]
        else:
            if handle in state["persistent"]:
                sys.exit(1)
            blob = {"ak.ctx": "ak.pub", "seal.ctx": "seal.pub"}.get(context)
            state["persistent"][handle] = Path(blob).read_text() if blob else "srk"
    path.write_text(json.dumps(state))
    if name == os.environ.get("SIGNET_TEST_INTERRUPT_TOOL") and (
        not os.environ.get("SIGNET_TEST_INTERRUPT_HANDLE") or args[-1] == os.environ["SIGNET_TEST_INTERRUPT_HANDLE"]
    ):
        import signal
        os.kill(os.getppid(), signal.SIGTERM)
        sys.exit(1)
if name == "signet-tpm":
    if args == ["tpm2_getcap", "handles-persistent"] and os.environ.get("SIGNET_TEST_CONTENDER"):
        import subprocess
        command = json.loads(os.environ.pop("SIGNET_TEST_CONTENDER"))
        log = Path(os.environ["SIGNET_TEST_LOG"]).with_name("contender")
        run = subprocess.run(command, env=dict(os.environ, SIGNET_TEST_LOG=str(log)),
                             capture_output=True, text=True, timeout=20)
        log.with_suffix(".result").write_text(json.dumps([run.returncode, run.stderr]))
    if args[0] == "--commit-generation":
        target = Path(os.environ["SIGNET_TEST_DATA"]) / "signet/active"
        pending = target.with_name("active.new")
        pending.unlink(missing_ok=True)
        pending.symlink_to(args[1])
        if os.environ.get("SIGNET_TEST_INTERRUPT_COMMIT") == "before":
            sys.exit(1)
        pending.replace(target)
        if os.environ.get("SIGNET_TEST_INTERRUPT_COMMIT") == "after":
            import signal
            os.kill(os.getppid(), signal.SIGTERM)
            sys.exit(1)
        sys.exit(0)
    if args == ["tpm2_flushcontext", "0x03000000"] and os.environ.get("SIGNET_TEST_FLUSH_ONCE"):
        path = Path(os.environ["SIGNET_TEST_FLUSH_ONCE"])
        if not path.exists():
            path.touch()
            sys.exit(1)
    if args == ["--gate-deadline"]:
        print("999999999999")
        sys.exit(0)
    if args == ["--restart-broker"]:
        if os.environ.get("TPM2TOOLS_TCTI", "device:/dev/tpm0") == "device:/dev/tpm0":
            sys.exit(1)
        if os.environ.get("SIGNET_TEST_RESTART_FAILURE", "0") != "0":
            sys.exit(int(os.environ["SIGNET_TEST_RESTART_FAILURE"]))
        if os.environ.get("SIGNET_TEST_BROKER_STALLED"):
            Path(os.environ["SIGNET_TEST_BROKER_STALLED"]).unlink(missing_ok=True)
        sys.exit(0)
    if args[0] == "tpm2_flushcontext" and os.environ.get("SIGNET_TEST_BROKER_STALLED"):
        if Path(os.environ["SIGNET_TEST_BROKER_STALLED"]).exists():
            print("signet-tpm: tpm2_flushcontext: watchdog expired", file=sys.stderr)
            sys.exit(124)
    if args[0] == os.environ.get("SIGNET_TEST_WATCHDOG_TOOL"):
        path = Path(os.environ["SIGNET_TEST_WATCHDOG_STATE"])
        count = int(path.read_text()) if path.exists() else 0
        path.write_text(str(count + 1))
        if count < int(os.environ["SIGNET_TEST_WATCHDOG_FAILURES"]):
            if os.environ.get("SIGNET_TEST_BROKER_STALLED"):
                Path(os.environ["SIGNET_TEST_BROKER_STALLED"]).touch()
            print("signet-tpm: " + args[0] + ": watchdog expired", file=sys.stderr)
            sys.exit(124)
    if args[0] == os.environ.get("SIGNET_TEST_TPM_FAILURE"):
        print("signet-tpm: " + args[0] + ": watchdog expired", file=sys.stderr)
        sys.exit(1)
    os.execv(str(Path(sys.argv[0]).with_name(args[0])), args)
elif name == "cat":
    if args == [os.environ.get("SIGNET_TEST_REMOVE_PIDFILE")]:
        Path(args[0]).unlink()
        print("cat: " + args[0] + ": No such file or directory", file=sys.stderr)
        sys.exit(1)
    if args == ["/system/etc/signet/pcrs"]:
        if os.environ.get("SIGNET_TEST_CONFIG") == "missing":
            sys.exit(1)
        print(os.environ["SIGNET_TEST_CONFIG"])
    else:
        if not args:
            sys.stdout.buffer.write(sys.stdin.buffer.read())
        for arg in args:
            sys.stdout.buffer.write(Path(arg).read_bytes())
elif name == "stat":
    print(os.environ.get("SIGNET_TEST_MARKER_STAT", "0 600"))
elif name == "rm":
    import subprocess
    subprocess.run(["/bin/rm", *args], check=True)
    if os.environ.get("SIGNET_TEST_ERROR_PATH") in args:
        Path(os.environ["SIGNET_TEST_ERROR_PATH"]).symlink_to(os.environ["SIGNET_TEST_ERROR_TARGET"])
elif name == "cp":
    if args[0] == "/dev/shmem/signet-eventlog":
        Path(args[1]).write_text("8 " + "00" * 32 + " /example\n")
    else:
        import shutil
        for source in args[:-1]:
            shutil.copy(source, args[-1])
elif name == "openssl":
    print("SHA2-256(key.bin)= " + "11" * 32)
elif name in ("tpm2_getrandom", "tpm2_unseal"):
    if name == "tpm2_unseal" and os.environ.get("SIGNET_TEST_POLICY_REFUSAL"):
        print("ERROR: Esys_Unseal(0x99D) - tpm:session(1):a policy check failed", file=sys.stderr)
        sys.exit(1)
    output = (Path(args[args.index("-o") + 1]).resolve() if "-o" in args
              else Path(os.readlink("/proc/self/fd/1")))
    if os.environ.get("SIGNET_TEST_KEY_OUTPUTS"):
        with open(os.environ["SIGNET_TEST_KEY_OUTPUTS"], "a") as stream:
            stream.write(json.dumps([name, str(output), "-o" in args]) + "\n")
    if "-o" in args:
        output.write_bytes(bytes(32))
    else:
        sys.stdout.buffer.write(bytes(int(os.environ.get("SIGNET_TEST_KEY_SIZE", "32"))))
    if name == "tpm2_unseal" and os.environ.get("SIGNET_TEST_KEY_COLLISION"):
        Path(os.environ["SIGNET_TEST_KEY_COLLISION"]).touch()
    sys.exit(0)
elif name == "tpm2_readpublic" and os.environ.get("SIGNET_TEST_MISSING_KEY"):
    print("ERROR: persistent object does not exist", file=sys.stderr)
    sys.exit(1)
elif name == "tpm2_readpublic" and "tss" in args and os.environ.get("SIGNET_TEST_OBJECT_STATE"):
    handle = args[args.index("-c") + 1]
    Path(args[args.index("-o") + 1]).write_text(state["persistent"][handle])
    sys.exit(0)
elif name == "tpm2_getcap" and os.environ.get("SIGNET_TEST_OBJECT_STATE"):
    if args == ["handles-transient"]:
        for handle in state["other_client_handles"] + state.get("own_handles", []):
            print("- " + handle)
    elif args == ["handles-persistent"]:
        for handle in state["persistent"]:
            print("- " + handle)
    elif args == ["handles-loaded-session"]:
        for handle in state.get("own_sessions", []):
            print("- " + handle)
if name.startswith("tpm2_"):
    if name == "tpm2_startauthsession":
        Path(args[args.index("-S") + 1]).write_text("session\n")
    for flag in ("-c", "-u", "-r", "-n", "-L", "-o"):
        if name == "tpm2_load" and flag in ("-u", "-r"):
            continue
        if flag in args:
            value = args[args.index(flag) + 1]
            if not value.startswith("0x") and (flag != "-c" or value.endswith(".ctx")):
                artifact = "artifact\n"
                if flag == "-u" and os.environ.get("SIGNET_TEST_OBJECT_STATE"):
                    artifact = f"{name} {state['next_handle']}\n"
                Path(value).write_text(artifact)
"""


class GuestScriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.shmem = self.root / "shmem"
        self.shmem.mkdir()
        self.data = self.root / "data"
        self.data.mkdir()
        (self.shmem / "signet-measure.complete").touch()
        (self.shmem / "signet-eventlog").write_text("8 " + "00" * 32 + " /example\n")
        self.log = self.root / "calls.jsonl"
        self.env = dict(
            os.environ,
            PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
            SIGNET_TEST_LOG=str(self.log),
            SIGNET_TEST_CONFIG="sha256:8,9,10,11",
            SIGNET_TEST_SHMEM=str(self.shmem),
            SIGNET_TEST_DATA=str(self.data),
            SIGNET_VM=str(self.root / "vm"),
            SIGNET_PORT="2232",
            SIGNET_WORK=str(self.root / "work"),
        )
        for name in (
            "cat",
            "stat",
            "rm",
            "cp",
            "openssl",
            "mkqnximage",
            "signet-arm-uefi",
            "ssh",
            "sleep",
            "signet-tpm",
            "controller",
            "on",
            "tpm2_getcap",
            "tpm2_evictcontrol",
            "tpm2_createprimary",
            "tpm2_createek",
            "tpm2_createak",
            "tpm2_readpublic",
            "tpm2_getrandom",
            "tpm2_createpolicy",
            "tpm2_create",
            "tpm2_load",
            "tpm2_flushcontext",
            "tpm2_quote",
            "tpm2_startauthsession",
            "tpm2_policypcr",
            "tpm2_unseal",
            "tpm2_pcrextend",
        ):
            stub = self.bin / name
            stub.write_text(STUB)
            stub.chmod(0o755)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_vm_and_work_are_isolated_from_the_calling_environment(self):
        self.assertEqual(self.env["SIGNET_VM"], str(self.root / "vm"))
        self.assertEqual(self.env["SIGNET_WORK"], str(self.root / "work"))
        self.assertEqual(self.env["SIGNET_PORT"], "2232")

    def run_script(self, path, *args):
        script = REPO / path
        if path == "image/build-image.sh":
            script = self.root / "build-image.sh"
            script.write_text((REPO / path).read_text().replace(
                'REPO=$(cd "$(dirname "$0")/.." && pwd -P)',
                "REPO=" + shlex.quote(str(REPO)),
            ).replace('bash "$REPO/image/build-arm-uefi.sh"', "signet-arm-uefi"))
        if path in ("image/bin/signet-gate", "image/bin/signet-provision", "image/bin/signet-quote"):
            script = self.root / Path(path).name
            script.write_text(
                (REPO / path).read_text().replace("/dev/shmem/", str(self.shmem) + "/")
                .replace("/data/signet", str(self.data / "signet"))
            )
        return subprocess.run(
            [
                "bash" if path.endswith(".sh") else "sh",
                str(script),
                *map(str, args),
            ],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def test_reprovision_cleans_owned_sessions_and_switches_after_creation(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state_path = self.root / "object-state"
        self.env["SIGNET_TEST_OBJECT_STATE"] = str(state_path)
        state_path.write_text(json.dumps({"other_client_handles": ["0x80000000"],
                                         "persistent": {}}))
        for number in range(3):
            result = self.run_script("image/bin/signet-provision", reference, self.root / "prov")
            self.assertEqual(result.returncode, 0, result.stderr)
            state = json.loads(state_path.read_text())
            self.assertEqual(state.get("own_sessions", []), [])
            self.assertEqual(state.get("own_handles", []), [])
            self.assertEqual(state["other_client_handles"], ["0x80000000"])
            active = (self.data / "signet/active/generation").read_text().strip()
            self.assertEqual(active, "a" if number % 2 == 0 else "b")
            self.assertEqual(set(state["persistent"]), {"0x81000001", *(
                ("0x81010002", "0x81010003") if active == "a" else
                ("0x81010004", "0x81010005"))})

    def provision_fixture(self, persistent):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state = self.root / "object-state"
        state.write_text(json.dumps({"other_client_handles": [], "persistent": persistent}))
        self.env["SIGNET_TEST_OBJECT_STATE"] = str(state)
        return reference, self.root / "provision", state

    def test_first_provision_preserves_foreign_alternate_pair(self):
        foreign = {"0x81010004": "another AK", "0x81010005": "another sealed key"}
        reference, out, state = self.provision_fixture(foreign)
        first = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(first.returncode, 0, first.stderr)
        original = json.loads(state.read_text())["persistent"]
        for handle, public in foreign.items():
            self.assertEqual(original.get(handle), public)
        self.log.unlink()
        retry = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(retry.returncode, 0)
        self.assertIn("0x81010004", retry.stderr)
        self.assertEqual(json.loads(state.read_text())["persistent"], original)
        self.assertFalse(any(call[0] == "tpm2_evictcontrol" for call in self.calls()))

    def test_reprovision_checks_both_inactive_objects_before_evicting(self):
        reference, out, state = self.provision_fixture({})
        first = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.env["SIGNET_TEST_INTERRUPT_COMMIT"] = "before"
        interrupted = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(interrupted.returncode, 0)
        del self.env["SIGNET_TEST_INTERRUPT_COMMIT"]
        current = json.loads(state.read_text())
        current["persistent"]["0x81010005"] = "foreign replacement"
        state.write_text(json.dumps(current))
        self.log.unlink()
        retry = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(retry.returncode, 0)
        self.assertIn("0x81010005", retry.stderr)
        self.assertEqual(json.loads(state.read_text())["persistent"], current["persistent"])
        self.assertFalse(any(call[0] == "tpm2_evictcontrol" for call in self.calls()))
        self.assertEqual((self.data / "signet/active/generation").read_text().strip(), "a")

    def test_reprovision_resumes_after_persisting_only_the_new_ak(self):
        reference, out, state = self.provision_fixture({})
        first = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(first.returncode, 0, first.stderr)
        original = json.loads(state.read_text())["persistent"]
        self.env.update(SIGNET_TEST_INTERRUPT_TOOL="tpm2_evictcontrol",
                        SIGNET_TEST_INTERRUPT_HANDLE="0x81010004")
        interrupted = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(interrupted.returncode, 0)
        partial = json.loads(state.read_text())["persistent"]
        partial.pop("0x81010004")
        self.assertEqual(partial, original)
        self.assertEqual((self.data / "signet/active/generation").read_text().strip(), "a")
        del self.env["SIGNET_TEST_INTERRUPT_TOOL"]
        retry = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual((self.data / "signet/active/generation").read_text().strip(), "b")

    def test_provision_refuses_concurrent_writer_before_bootstrap(self):
        reference, out, _ = self.provision_fixture({})
        self.env["SIGNET_TEST_CONTENDER"] = json.dumps([
            "sh", str(self.root / "signet-provision"), str(reference),
            str(self.root / "contender-out"), "sha256:8,9,10,11",
        ])
        owner = self.run_script("image/bin/signet-provision", reference, out)
        code, error = json.loads((self.root / "contender.result").read_text())
        self.assertNotEqual(code, 0)
        self.assertIn("provision.lock", error)
        self.assertFalse((self.root / "contender").exists())
        self.assertEqual(owner.returncode, 0, owner.stderr)
        self.assertFalse((self.data / "signet/provision.lock").exists())

    def test_term_while_acquiring_provision_lock_releases_it(self):
        reference, out, state = self.provision_fixture({})
        lock = self.data / "signet/provision.lock"
        mkdir = self.bin / "mkdir"
        mkdir.write_text("""#!/bin/sh
/bin/mkdir "$@" || exit 1
if [ "$1" = "$SIGNET_TEST_LOCK" ]; then kill -TERM "$PPID"; fi
""")
        mkdir.chmod(0o755)
        self.env["SIGNET_TEST_LOCK"] = str(lock)
        interrupted = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(interrupted.returncode, 0)
        self.assertFalse(lock.exists())
        self.assertEqual(json.loads(state.read_text())["persistent"], {})
        self.assertFalse(any(call[0].startswith("tpm2_") for call in self.calls()))
        mkdir.unlink()
        retry = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(retry.returncode, 0, retry.stderr)

    def test_first_generation_rename_interruption_is_retryable(self):
        reference, out, state = self.provision_fixture({})
        generation = self.data / "signet/a"
        active = generation.with_name("active")
        move = self.bin / "mv"
        move.write_text("""#!/bin/sh
if [ "$2" = "$SIGNET_TEST_FIRST_GENERATION" ]; then
    if [ "$SIGNET_TEST_RENAME_BOUNDARY" = after ]; then /bin/mv "$@" || exit 1; fi
    kill -TERM "$PPID"
    exit 1
fi
exec /bin/mv "$@"
""")
        move.chmod(0o755)
        self.env["SIGNET_TEST_FIRST_GENERATION"] = str(generation)
        for boundary in ("before", "after"):
            with self.subTest(boundary=boundary):
                self.env["SIGNET_TEST_RENAME_BOUNDARY"] = boundary
                interrupted = self.run_script("image/bin/signet-provision", reference, out)
                self.assertNotEqual(interrupted.returncode, 0)
                self.assertFalse(active.is_symlink())
                self.assertFalse((generation.parent / "provision.lock").exists())
                persistent = json.loads(state.read_text())["persistent"]
                self.assertIn("0x81010002", persistent)
                self.assertIn("0x81010003", persistent)
                if boundary == "before":
                    candidate, = generation.parent.glob("new.*")
                else:
                    candidate = generation
                self.assertEqual((candidate / "ak.pub").read_text(), persistent["0x81010002"])
                self.assertEqual((candidate / "seal.pub").read_text(), persistent["0x81010003"])
        move.unlink()
        retry = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertTrue((out / "ak.pub").is_file())
        self.assertTrue((out / "seal.pub").is_file())

    def test_interrupted_reprovision_keeps_old_keys_and_enrollment(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state_path = self.root / "object-state"
        old = {"0x81000001": "old", "0x81010002": "old", "0x81010003": "old"}
        state_path.write_text(json.dumps({"other_client_handles": [], "persistent": old}))
        self.env.update(SIGNET_TEST_OBJECT_STATE=str(state_path),
                        SIGNET_TEST_INTERRUPT_TOOL="tpm2_createak")
        out = self.root / "provision"
        out.mkdir()
        (out / "ak.pem").write_text("old enrollment")
        (out / "ak.pub").write_text(old["0x81010002"])
        (out / "seal.pub").write_text(old["0x81010003"])
        result = self.run_script("image/bin/signet-provision", reference, out)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(any(call[0] == "tpm2_createak" for call in self.calls()))
        self.assertEqual(json.loads(state_path.read_text())["persistent"], old)
        self.assertEqual((out / "ak.pem").read_text(), "old enrollment")
        self.assertEqual((self.data / "signet/active/generation").read_text().strip(), "a")

    def test_generation_commit_switches_enrollment_with_keys_on_interruption(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state = self.root / "object-state"
        state.write_text(json.dumps({"other_client_handles": [], "persistent": {}}))
        self.env["SIGNET_TEST_OBJECT_STATE"] = str(state)
        out = self.root / "provision"
        result = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        old = (out / "ak.pem").resolve()
        for boundary, expected in (("before", "a"), ("after", "b")):
            with self.subTest(boundary=boundary):
                self.env["SIGNET_TEST_INTERRUPT_COMMIT"] = boundary
                result = self.run_script("image/bin/signet-provision", reference, out)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.data / "signet/active/generation").read_text().strip(), expected)
                self.assertEqual((out / "ak.pem").resolve(), self.data / f"signet/{expected}/ak.pem")
                self.assertTrue((out / "ak.pem").is_file())
                if expected == "a":
                    self.assertEqual((out / "ak.pem").resolve(), old)

    def test_failed_cleanup_retries_only_remaining_owned_handles(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state = self.root / "object-state"
        state.write_text(json.dumps({"other_client_handles": ["0x80000000"], "persistent": {}}))
        self.env.update(SIGNET_TEST_OBJECT_STATE=str(state),
                        SIGNET_TEST_FLUSH_ONCE=str(self.root / "flushed"))
        result = self.run_script("image/bin/signet-provision", reference, self.root / "out")
        self.assertNotEqual(result.returncode, 0)
        after = json.loads(state.read_text())
        self.assertEqual(after.get("own_sessions", []), [])
        self.assertEqual(after.get("own_handles", []), [])
        self.assertEqual(after["other_client_handles"], ["0x80000000"])

    def test_unavailable_cleanup_retains_owned_receipts_without_plaintext(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state = self.root / "object-state"
        old = {"0x81000001": "old", "0x81010002": "old", "0x81010003": "old"}
        state.write_text(json.dumps({"other_client_handles": [], "persistent": old}))
        self.env.update(SIGNET_TEST_OBJECT_STATE=str(state),
                        SIGNET_TEST_TPM_FAILURE="tpm2_flushcontext")
        out = self.root / "out"
        out.mkdir()
        (out / "ak.pub").write_text(old["0x81010002"])
        (out / "seal.pub").write_text(old["0x81010003"])
        result = self.run_script("image/bin/signet-provision", reference, out)
        self.assertEqual(result.returncode, 1)
        self.assertIn("TPM cleanup incomplete; recovery state", result.stderr)
        stage, = (self.data / "signet").glob("new.*")
        self.assertIn("+ 0x03000000", (stage / "handles").read_text())
        self.assertFalse((stage / "key.bin").exists())
        self.assertEqual(json.loads(state.read_text())["persistent"], old)

    def test_plaintext_is_created_only_in_shared_memory(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        outputs = self.root / "key-outputs"
        self.env["SIGNET_TEST_KEY_OUTPUTS"] = str(outputs)
        for tool, args in (("signet-provision", (reference, self.root / "out")),
                           ("signet-gate", ("controller",))):
            result = self.run_script("image/bin/" + tool, *args)
            self.assertEqual(result.returncode, 0, result.stderr)
        observed = [json.loads(line) for line in outputs.read_text().splitlines()]
        self.assertEqual([tool for tool, _, _ in observed], ["tpm2_getrandom", "tpm2_unseal"])
        for tool, path, opens_named_output in observed:
            with self.subTest(tool=tool):
                self.assertEqual(Path(path).parent, self.shmem)
                self.assertFalse(opens_named_output)
                self.assertFalse(Path(path).exists())
        create = next(call for call in self.calls() if call[0] == "tpm2_create")
        self.assertEqual(create[create.index("-i") + 1], observed[0][1])

    def test_provision_invalid_selection_and_reference_size_precede_tpm_changes(self):
        reference = self.root / "reference"
        for selection, length in (
            ("sha256:4", 128),
            ("sha256:4,8,9,10", 96),
            ("sha256:8,9,10", 128),
            ("sha256:8,9,10", 0),
        ):
            with self.subTest(selection=selection, length=length):
                reference.write_bytes(bytes(length))
                out = self.root / "provision"
                result = self.run_script(
                    "image/bin/signet-provision", reference, out, selection
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(out.exists())
                self.assertEqual(self.calls(), [])

    def test_provision_selection_and_reference_reach_policy_tool(self):
        for selection, length in (
            ("sha256:8,9,10,11", 128), ("sha256:4,8,9,10,11", 160),
            ("sha256:8,9,10,11,12,13,14,15", 256),
            ("sha256:4,8,9,10,11,12,13,14,15", 288),
        ):
            with self.subTest(selection=selection):
                reference = self.root / f"reference-{length}"
                reference.write_bytes(bytes(length))
                result = self.run_script(
                    "image/bin/signet-provision",
                    reference,
                    self.root / f"provision-{length}",
                    selection,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                policies = [
                    call for call in self.calls() if call[0] == "tpm2_createpolicy"
                ]
                self.assertEqual(
                    policies[-1],
                    [
                        "tpm2_createpolicy",
                        "--policy-pcr",
                        "-l",
                        selection,
                        "-f",
                        str(reference),
                        "-L",
                        "seal.policy",
                    ],
                )

    def test_provision_refuses_short_random_key_before_sealing(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        self.env["SIGNET_TEST_KEY_SIZE"] = "31"
        result = self.run_script("image/bin/signet-provision", reference, self.root / "out")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call[0] == "tpm2_create" for call in self.calls()))
        self.assertFalse(list(self.shmem.glob("signet-provision.*")))

    def test_provision_requires_zero_boot_window_reference(self):
        for selection in ("sha256:8,9,10,11", "sha256:4,8,9,10,11", "sha256:8,11,15"):
            with self.subTest(selection=selection):
                reference = self.root / "reference"
                pcrs = [int(value) for value in selection.split(":")[1].split(",")]
                content = bytearray(32 * len(pcrs))
                content[32 * pcrs.index(11) + 31] = 1
                reference.write_bytes(content)
                result = self.run_script("image/bin/signet-provision", reference, self.root / "out", selection)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("PCR 11 reference must be zero", result.stderr)
                self.assertFalse(any(call[0].startswith("tpm2_") for call in self.calls()))

    def test_provision_preserves_foreign_objects_and_unloads_its_own(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        state_path = self.root / "object-state"
        self.env["SIGNET_TEST_OBJECT_STATE"] = str(state_path)
        other_handles = ["0x80000000", "0x80000001"]
        for transport in (None, "tabrm"):
            with self.subTest(transport=transport):
                if transport is None:
                    self.env.pop("TPM2TOOLS_TCTI", None)
                else:
                    self.env["TPM2TOOLS_TCTI"] = transport
                state_path.write_text(
                    json.dumps({"other_client_handles": other_handles})
                )
                result = self.run_script(
                    "image/bin/signet-provision",
                    reference,
                    self.root / "provision",
                    "sha256:8,9,10,11",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                state = json.loads(state_path.read_text())
                self.assertEqual(state["other_client_handles"], other_handles)
                self.assertEqual(state["own_handles"], [])
                self.assertGreater(state["next_handle"], 2)
                self.assertEqual(set(state["tctis"]), {transport or "device:/dev/tpm0"})
                for call in self.calls():
                    if call[0] == "tpm2_flushcontext":
                        self.assertFalse(set(call[1:]) & {"-t", "-l", "-s"}, call)

    def test_guest_tpm_calls_all_use_bounded_wrapper(self):
        for name in ("signet-gate", "signet-provision", "signet-quote"):
            with self.subTest(script=name):
                for line in (REPO / "image/bin" / name).read_text().splitlines():
                    if "tpm2_" in line and not line.lstrip().startswith("#"):
                        self.assertIn("signet-tpm tpm2_", line)
                    if "tpm2_flushcontext" in line:
                        self.assertFalse(set(line.split()) & {"-t", "-l", "-s"}, line)

    def test_gate_requires_measurement_completion_before_tpm_or_controller(self):
        (self.shmem / "signet-measure.complete").unlink()
        result = self.run_script("image/bin/signet-gate", "controller-must-not-start")
        self.assertEqual(result.returncode, 1)
        self.assertIn("measurement did not complete", result.stdout)
        self.assertFalse(any(call[0].startswith("tpm2_") for call in self.calls()))

    def test_gate_completed_measurement_runs_controller_and_removes_key(self):
        # The guest's dd rejects conv=excl even though its help advertises the option.
        dd = self.bin / "dd"
        dd.write_text('#!/bin/sh\nfor arg do\n'
                      '    [ "$arg" != conv=excl ] || { echo "dd: bad conv=excl" >&2; exit 1; }\n'
                      'done\nexec /bin/dd "$@"\n')
        dd.chmod(0o755)
        result = self.run_script("image/bin/signet-gate", "controller", "argument")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("key unsealed; starting controller", result.stdout)
        self.assertIn(
            ["controller", "argument", "--key-fd", "0"], self.calls()
        )
        session = [call for call in self.calls() if call[0] == "tpm2_startauthsession"][-1]
        self.assertIn(["tpm2_flushcontext", session[session.index("-S") + 1]], self.calls())
        self.assertFalse((self.shmem / "signet-key").exists())

    def test_gate_does_not_use_shared_key_path(self):
        target = self.root / "unrelated"
        target.write_text("preserved")
        shared = self.shmem / "signet-key"
        shared.symlink_to(target)
        result = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(shared.is_symlink())
        self.assertEqual(target.read_text(), "preserved")

    def test_gate_closes_boot_window_before_cleanup_and_controller(self):
        result = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [call for call in self.calls() if call[0].startswith("tpm2_") or call[0] == "controller"]
        unseal = next(i for i, call in enumerate(calls) if call[0] == "tpm2_unseal")
        self.assertEqual(calls[unseal + 1], ["tpm2_pcrextend", "11:sha256=" + hashlib.sha256(b"signet-boot-window-closed").hexdigest()])
        self.assertEqual(calls[unseal + 2][0], "tpm2_flushcontext")
        self.assertEqual(calls[-1], ["controller", "--key-fd", "0"])

    def test_gate_secure_controller_transition_preserves_pipe(self):
        for mode in ("secure", "open"):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                self.env["SIGNET_SECPOL"] = mode
                result = self.run_script("image/bin/signet-gate", "controller", "argument")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(["on", "-T", "signet_controller_t", "controller", "argument", "--key-fd", "0"], self.calls())
                self.assertIn(["controller", "argument", "--key-fd", "0"], self.calls())

    def test_gate_without_policy_runs_the_controller_unconfined(self):
        for mode in ("no", None):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                if mode is None:
                    self.env.pop("SIGNET_SECPOL", None)
                else:
                    self.env["SIGNET_SECPOL"] = mode
                result = self.run_script("image/bin/signet-gate", "controller")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any(call[0] == "on" for call in self.calls()))
                self.assertIn(["controller", "--key-fd", "0"], self.calls())

    def test_gate_close_failure_does_not_retry_or_release_key(self):
        self.env.update(TPM2TOOLS_TCTI="tabrm", SIGNET_TEST_WATCHDOG_TOOL="tpm2_pcrextend",
                        SIGNET_TEST_WATCHDOG_STATE=str(self.root / "watchdog-count"),
                        SIGNET_TEST_WATCHDOG_FAILURES="1")
        result = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(sum(call[0] == "tpm2_unseal" for call in self.calls()), 1)
        self.assertNotIn(["signet-tpm", "--restart-broker"], self.calls())
        self.assertFalse(any(call[0] == "controller" for call in self.calls()))
        self.assertFalse(list(self.shmem.glob("signet-unseal.*")))

    def test_gate_rejects_wrong_key_size_after_closing_boot_window(self):
        for size in (0, 31, 33, 128):
            with self.subTest(size=size):
                self.log.unlink(missing_ok=True)
                self.env["SIGNET_TEST_KEY_SIZE"] = str(size)
                result = self.run_script("image/bin/signet-gate", "controller")
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any(call[0] == "controller" for call in self.calls()))
                self.assertTrue(any(call[0] == "tpm2_pcrextend" for call in self.calls()))
                self.assertFalse(list(self.shmem.glob("signet-unseal.*")))

    def test_gate_absent_key_retains_master_output(self):
        self.env["SIGNET_TEST_MISSING_KEY"] = "1"
        result = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(
            result.stdout,
            "signet-gate: no sealed key at 0x81010003 (run signet-provision); not starting controller\n",
        )
        self.assertFalse(any(call[0] == "controller" for call in self.calls()))
        self.assertNotIn(["signet-tpm", "--restart-broker"], self.calls())

    def test_gate_requires_root_owned_private_marker(self):
        for metadata in ("1000 600", "0 644", "0 1600", "", "0 777"):
            with self.subTest(metadata=metadata):
                self.env["SIGNET_TEST_MARKER_STAT"] = metadata
                result = self.run_script(
                    "image/bin/signet-gate", "controller-must-not-start"
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("measurement did not complete", result.stdout)
                self.assertFalse(
                    any(call[0].startswith("tpm2_") for call in self.calls())
                )

    def test_gate_policy_refusal_has_exclusive_sealed_prefix(self):
        self.env["SIGNET_TEST_POLICY_REFUSAL"] = "1"
        result = self.run_script("image/bin/signet-gate", "controller-must-not-start")
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "key stays sealed: measurements do not match the sealed policy;",
            result.stdout,
        )
        self.assertFalse((self.shmem / "signet-key").exists())
        self.assertFalse((self.shmem / "signet-gate.errors").exists())
        self.assertNotIn(["signet-tpm", "--restart-broker"], self.calls())

    def test_gate_cleanup_failure_cannot_count_as_policy_refusal(self):
        self.env["SIGNET_TEST_POLICY_REFUSAL"] = "1"
        self.env["SIGNET_TEST_TPM_FAILURE"] = "tpm2_flushcontext"
        result = self.run_script("image/bin/signet-gate", "controller-must-not-start")
        self.assertEqual(result.returncode, 1)
        self.assertIn("TPM call failed", result.stdout)
        self.assertNotIn("key stays sealed", result.stdout)
        self.assertFalse((self.shmem / "signet-key").exists())

    def test_gate_can_run_when_earlier_failure_retained_its_pid_directory(self):
        self.env["SIGNET_TEST_TPM_FAILURE"] = "tpm2_flushcontext"
        failed = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(failed.returncode, 1, failed.stderr)
        state = self.data / "signet"
        retained, = state.glob("gate.*")
        errors = (retained / "errors").read_bytes()
        self.assertTrue(errors)
        del self.env["SIGNET_TEST_TPM_FAILURE"]
        # Give the old evidence the PID of the shell that will run this gate.
        retry = subprocess.run(
            ["sh", "-c", 'mv "$1" "$2/gate.$$" && exec sh "$3" controller',
             "sh", str(retained), str(state), str(self.root / "signet-gate")],
            env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(retry.returncode, 0, retry.stderr)
        previous, = state.glob("gate.*")
        self.assertEqual((previous / "errors").read_bytes(), errors)

    def test_gate_diagnostics_do_not_follow_shared_path_symlink(self):
        target = self.root / "diagnostic-target"
        target.write_text("unchanged")
        self.env["SIGNET_TEST_ERROR_PATH"] = str(self.shmem / "signet-gate.errors")
        self.env["SIGNET_TEST_ERROR_TARGET"] = str(target)
        self.env["SIGNET_TEST_POLICY_REFUSAL"] = "1"
        result = self.run_script("image/bin/signet-gate", "controller-must-not-start")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(target.read_text(), "unchanged")

    def test_gate_tool_failure_keeps_controller_shut_and_reports_watchdog(self):
        for tool in (
            "tpm2_readpublic",
            "tpm2_startauthsession",
            "tpm2_policypcr",
            "tpm2_unseal",
            "tpm2_flushcontext",
        ):
            with self.subTest(tool=tool):
                self.env["SIGNET_TEST_TPM_FAILURE"] = tool
                result = self.run_script(
                    "image/bin/signet-gate", "controller-must-not-start"
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("not starting controller-must-not-start", result.stdout)
                self.assertIn("watchdog expired", result.stderr)
                self.assertNotIn("key stays sealed", result.stdout)
                self.assertIn("TPM call failed", result.stdout)
                self.assertFalse((self.shmem / "signet-key").exists())

    def test_gate_watchdog_restarts_once_and_retries_entire_sequence(self):
        sequence = (
            "tpm2_readpublic",
            "tpm2_startauthsession",
            "tpm2_policypcr",
            "tpm2_unseal",
            "tpm2_flushcontext",
        )
        for failed in sequence:
            with self.subTest(tool=failed):
                self.log.unlink(missing_ok=True)
                state = self.root / "watchdog-count"
                state.unlink(missing_ok=True)
                self.env.update(
                    TPM2TOOLS_TCTI="tabrm",
                    SIGNET_TEST_WATCHDOG_TOOL=failed,
                    SIGNET_TEST_WATCHDOG_STATE=str(state),
                    SIGNET_TEST_WATCHDOG_FAILURES="1",
                )
                result = self.run_script("image/bin/signet-gate", "controller")
                if failed == "tpm2_flushcontext":
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("TPM cleanup incomplete", result.stderr)
                    self.assertFalse(any(call[0] == "controller" for call in self.calls()))
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                wrappers = [call for call in self.calls() if call[0] == "signet-tpm"]
                self.assertEqual(wrappers.count(["signet-tpm", "--restart-broker"]), 1)
                for tool in sequence[:-1]:
                    attempts = (
                        2 if sequence.index(tool) <= sequence.index(failed) else 1
                    )
                    self.assertEqual(
                        sum(call[1] == tool for call in wrappers), attempts, wrappers
                    )
                self.assertEqual(
                    sum(call[0] == "controller" for call in self.calls()), 1
                )

    def test_gate_second_watchdog_or_restart_failure_fails_closed(self):
        for failures, restart_failure in (("2", "0"), ("1", "1")):
            with self.subTest(failures=failures, restart_failure=restart_failure):
                self.log.unlink(missing_ok=True)
                state = self.root / "watchdog-count"
                state.unlink(missing_ok=True)
                self.env.update(
                    TPM2TOOLS_TCTI="tabrm",
                    SIGNET_TEST_WATCHDOG_TOOL="tpm2_readpublic",
                    SIGNET_TEST_WATCHDOG_STATE=str(state),
                    SIGNET_TEST_WATCHDOG_FAILURES=failures,
                    SIGNET_TEST_RESTART_FAILURE=restart_failure,
                )
                result = self.run_script("image/bin/signet-gate", "controller")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(
                    self.calls().count(["signet-tpm", "--restart-broker"]), 1
                )
                self.assertFalse(any(call[0] == "controller" for call in self.calls()))
                self.assertFalse((self.shmem / "signet-key").exists())

    def test_gate_restarts_stalled_broker_before_session_cleanup(self):
        for failed in ("tpm2_policypcr", "tpm2_unseal"):
            with self.subTest(tool=failed):
                self.log.unlink(missing_ok=True)
                count = self.root / "watchdog-count"
                count.unlink(missing_ok=True)
                self.env.update(
                    TPM2TOOLS_TCTI="tabrm",
                    SIGNET_TEST_WATCHDOG_TOOL=failed,
                    SIGNET_TEST_WATCHDOG_STATE=str(count),
                    SIGNET_TEST_WATCHDOG_FAILURES="1",
                    SIGNET_TEST_BROKER_STALLED=str(self.root / "broker-stalled"),
                )
                result = self.run_script("image/bin/signet-gate", "controller")
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.calls()
                restart = calls.index(["signet-tpm", "--restart-broker"])
                flushes = [n for n, call in enumerate(calls)
                           if call[:2] == ["signet-tpm", "tpm2_flushcontext"]]
                self.assertEqual(len(flushes), 1)
                self.assertGreater(flushes[0], restart)
                self.assertEqual(sum(call[0] == "controller" for call in calls), 1)
                self.assertFalse(list((self.data / "signet").glob("gate.*")))

    def test_gate_direct_timeout_does_not_repeat_the_failed_tpm_command(self):
        self.env.update(
            TPM2TOOLS_TCTI="device:/dev/tpm0",
            SIGNET_TEST_WATCHDOG_TOOL="tpm2_readpublic",
            SIGNET_TEST_WATCHDOG_STATE=str(self.root / "watchdog-count"),
            SIGNET_TEST_WATCHDOG_FAILURES="1",
        )
        result = self.run_script("image/bin/signet-gate", "controller")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.calls().count(["signet-tpm", "tpm2_readpublic", "-c", "0x81010003"]), 1)
        self.assertFalse(any(call[0] == "controller" for call in self.calls()))

    def test_provision_capability_failure_stops_before_object_changes(self):
        reference = self.root / "reference"
        reference.write_bytes(bytes(128))
        self.env["SIGNET_TEST_TPM_FAILURE"] = "tpm2_getcap"
        result = self.run_script(
            "image/bin/signet-provision", reference, self.root / "provision"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("watchdog expired", result.stderr)
        self.assertFalse(any(call[0] == "tpm2_createprimary" for call in self.calls()))

    def test_quote_tool_failure_stops_before_copying_eventlog(self):
        nonce = self.root / "nonce"
        nonce.write_text("ab" * 32 + "\n")
        self.env["SIGNET_TEST_TPM_FAILURE"] = "tpm2_quote"
        result = self.run_script("image/bin/signet-quote", nonce, self.root / "quote")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("watchdog expired", result.stderr)
        self.assertFalse((self.root / "quote/eventlog").exists())

    def test_quote_selection_and_nonce_reach_quote_tool(self):
        nonce = self.root / "nonce"
        nonce.write_text("ab" * 32 + "\n")
        for selection in (
            "sha256:8,9,10", "sha256:4,8,9,10", "sha256:8,9,10,11",
            "sha256:4,8,9,10,11", "sha256:8,9,10,11,12,13,14,15",
            "sha256:4,8,9,10,11,12,13,14,15", "sha256:11",
        ):
            with self.subTest(selection=selection):
                result = self.run_script(
                    "image/bin/signet-quote", nonce, self.root / "quote", selection
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                quote = [call for call in self.calls() if call[0] == "tpm2_quote"][-1]
                self.assertEqual(quote[quote.index("-l") + 1], selection)
                self.assertEqual(quote[quote.index("-q") + 1], "ab" * 32)
        before = self.calls()
        result = self.run_script(
            "image/bin/signet-quote", nonce, self.root / "bad-quote", "sha256:4"
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.calls(), before)
        self.assertFalse((self.root / "bad-quote").exists())

    def test_quote_default_omits_boot_window_after_validating_configuration(self):
        nonce = self.root / "nonce"
        nonce.write_text("ab" * 32)
        for configured, expected in (
            ("sha256:8,9,10,11", "sha256:8,9,10"),
            ("sha256:4,8,9,10,11", "sha256:4,8,9,10"),
            ("sha256:8,11,15", "sha256:8,15"),
        ):
            with self.subTest(configured=configured):
                self.env["SIGNET_TEST_CONFIG"] = configured
                result = self.run_script("image/bin/signet-quote", nonce, self.root / "quote")
                self.assertEqual(result.returncode, 0, result.stderr)
                quote = [call for call in self.calls() if call[0] == "tpm2_quote"][-1]
                self.assertEqual(quote[quote.index("-l") + 1], expected)

    def test_quote_rejects_invalid_original_configuration_and_empty_default(self):
        nonce = self.root / "nonce"
        nonce.write_text("ab" * 32)
        for configured in ("sha256:11", "sha256:4,11", "sha256:8,11,11", "sha256:11,8", "sha256:8,,11", "sha256:8,11,", "sha256:8,011", "sha256:8,11; true"):
            with self.subTest(configured=configured):
                self.log.unlink(missing_ok=True)
                self.env["SIGNET_TEST_CONFIG"] = configured
                result = self.run_script("image/bin/signet-quote", nonce, self.root / "quote")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(any(call[0].startswith("tpm2_") for call in self.calls()))
        self.log.unlink(missing_ok=True)
        result = self.run_script("image/bin/signet-quote", nonce, self.root / "quote", "")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.calls(), [])

    def test_active_generation_selects_matching_quote_and_gate_handles(self):
        state = self.data / "signet"
        (state / "active").mkdir(parents=True)
        nonce = self.root / "nonce"
        nonce.write_text("ab" * 32)
        for active, ak, sealed in (("a", "0x81010002", "0x81010003"),
                                  ("b", "0x81010004", "0x81010005")):
            with self.subTest(active=active):
                (state / "active/generation").write_text(active + "\n")
                for tool, args in (("signet-quote", (nonce, self.root / "quote")),
                                   ("signet-gate", ("controller",))):
                    result = self.run_script("image/bin/" + tool, *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                quoted = [call for call in self.calls() if call[0] == "tpm2_quote"][-1]
                unsealed = [call for call in self.calls() if call[0] == "tpm2_unseal"][-1]
                self.assertEqual(quoted[quoted.index("-c") + 1], ak)
                self.assertEqual(unsealed[unsealed.index("-c") + 1], sealed)
        (state / "active/generation").write_text("invalid\n")
        self.log.unlink()
        for tool, args in (("signet-quote", (nonce, self.root / "quote")),
                           ("signet-gate", ("controller",))):
            result = self.run_script("image/bin/" + tool, *args)
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0].startswith("tpm2_") for call in self.calls()))

    def test_gate_uses_full_configured_selection(self):
        for selection in ("sha256:8,9,10,11", "sha256:4,8,9,10,11",
                          "sha256:8,9,10,11,12,13,14,15",
                          "sha256:4,8,9,10,11,12,13,14,15"):
            with self.subTest(selection=selection):
                self.env["SIGNET_TEST_CONFIG"] = selection
                result = self.run_script("image/bin/signet-gate", "controller")
                self.assertEqual(result.returncode, 0, result.stderr)
                policy = [call for call in self.calls() if call[0] == "tpm2_policypcr"][-1]
                self.assertEqual(policy[policy.index("-l") + 1], selection)

    def test_gate_missing_or_invalid_config_never_calls_tpm_or_program(self):
        for config in ("missing", "", "sha256:4", "sha256:8,9,10", "sha256:4,8,9,10; true"):
            with self.subTest(config=config):
                self.env["SIGNET_TEST_CONFIG"] = config
                result = self.run_script(
                    "image/bin/signet-gate", "controller-must-not-start"
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(
                    all(
                        call == ["cat", "/system/etc/signet/pcrs"] or call[0] == "rm"
                        for call in self.calls()
                    )
                )

    def test_runner_existing_pidfile_preserves_firmware_variables(self):
        vm = self.root / "vm"
        output = vm / "output"
        output.mkdir(parents=True)
        (output / "qemu.pid").write_text("999999")
        firmware = output / "firmware-vars.fd"
        firmware.write_bytes(b"unchanged variables")
        for arch in ("x86_64", "aarch64le"):
            with self.subTest(arch=arch):
                self.env.update(
                    SIGNET_VM=str(vm), SIGNET_ARCH=arch, SIGNET_BOOT_MODE="uefi"
                )
                result = self.run_script("host/run-vm.sh")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("pidfile exists", result.stderr)
                self.assertIn(
                    f"signet-run: VM={vm} port={self.env['SIGNET_PORT']}", result.stdout
                )
                self.assertEqual(firmware.read_bytes(), b"unchanged variables")
                self.assertEqual(self.calls(), [])

    def test_stop_without_pidfiles_never_runs_guest_commands(self):
        result = self.run_script("host/stop-vm.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn(
            f"signet-stop: VM={self.env['SIGNET_VM']} port={self.env['SIGNET_PORT']}",
            result.stdout,
        )
        self.assertEqual(self.calls(), [])

    def test_image_build_existing_pidfile_precedes_snippet_changes(self):
        vm = self.root / "vm"
        (vm / "output").mkdir(parents=True)
        (vm / "output/qemu.pid").write_text("999999")
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text(":\n")
        self.env.update(SIGNET_VM=str(vm), QNX_SDP=str(sdp), SIGNET_ARCH="x86_64")
        result = self.run_script("image/build-image.sh")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse((vm / "local").exists())
        self.assertEqual(self.calls(), [])

    def test_manifest_covers_policy_selection_and_key_tools(self):
        manifest = (REPO / "image/etc/signet/measure.list").read_text().splitlines()
        for entry in ("10 /system/etc/signet/pcrs", "9 /system/bin/signet-provision", "9 /system/bin/signet-quote"):
            self.assertEqual(manifest.count(entry), 1)
        config = json.loads((REPO / "image/etc/tabrm.cfg").read_text())
        self.assertIs(config["background"], False)

    def test_manifest_measures_every_installed_tpm2_tool(self):
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
        target = self.root / "target"
        tools = target / "x86_64/usr/bin"
        tools.mkdir(parents=True)
        (tools / "tpm2_getrandom").touch()
        (tools / "tpm2_unmeasured").touch()
        self.env.update(
            QNX_SDP=str(sdp),
            SIGNET_TEST_TARGET=str(target),
            SIGNET_VM=str(self.root / "vm-tools"),
            SIGNET_ARCH="x86_64",
        )
        result = self.run_script("image/build-image.sh")
        self.assertEqual(result.returncode, 1)
        self.assertIn("tpm2_unmeasured is not in image/etc/signet/measure.list", result.stderr)
        self.assertEqual([call for call in self.calls() if call[0] == "mkqnximage"], [])

    def test_manifest_measures_the_tss_libraries_the_image_installs(self):
        manifest = (REPO / "image/etc/signet/measure.list").read_text().splitlines()
        script = (REPO / "image/build-image.sh").read_text()
        for name in (
            "libtss2-mu.so.1",
            "libtss2-sys.so.1",
            "libtss2-rc.so.1",
            "libtss2-esys.so.1",
            "libtss2-tctildr.so.1",
            "libtss2_helper.so.1",
            "libtcti_tabrm.so.1",
            "libtss2-tcti-tabrm.so.0",
        ):
            self.assertIn("lib/" + name, script)
            self.assertIn("9 /system/lib/" + name, manifest)

    def test_image_architecture_selects_matching_files_policy_and_platform_address(
        self,
    ):
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
        target = self.root / "target"
        self.env.update(QNX_SDP=str(sdp), SIGNET_TEST_TARGET=str(target), SIGNET_SECPOL="no")
        for arch, mode, policy in (
            ("x86_64", "uefi", "sha256:4,8,9,10,11"),
            ("x86_64", "bios", "sha256:8,9,10,11"),
            ("aarch64le", "uefi", "sha256:4,8,9,10,11"),
            ("aarch64le", "raw", "sha256:8,9,10,11"),
        ):
            with self.subTest(arch=arch, mode=mode):
                vm = self.root / f"{arch}-{mode}"
                tools = target / arch / "usr/bin"
                tools.mkdir(parents=True, exist_ok=True)
                (tools / "tpm2_getrandom").touch()
                self.env.update(
                    SIGNET_VM=str(vm),
                    SIGNET_ARCH=arch,
                    SIGNET_BOOT_MODE=mode,
                    SIGNET_TPM_BASE="0xc000000",
                )
                before_build = len(self.calls())
                result = self.run_script("image/build-image.sh")
                self.assertEqual(result.returncode, 0, result.stderr)
                helper_calls = [call for call in self.calls()[before_build:] if call[0] == "signet-arm-uefi"]
                self.assertEqual(len(helper_calls), int(arch == "aarch64le" and mode == "uefi"))
                self.assertEqual((vm / "local/signet-pcrs").read_text().strip(), policy)
                files = (vm / "local/snippets/system_files.custom").read_text()
                ifs_files = (vm / "local/snippets/ifs_files.custom").read_text()
                self.assertEqual(
                    ifs_files,
                    f"[perms=0755] signet-tpm={REPO}/build/{arch}/signet-tpm\n",
                )
                self.assertNotIn("signet-tpm", files)
                manifest = (vm / "local/signet-measure.list").read_bytes()
                master = (REPO / "image/etc/signet/measure.list").read_bytes()
                self.assertEqual(manifest, master)
                self.assertIn(
                    f"etc/signet/measure.list={vm}/local/signet-measure.list", files
                )
                self.assertIn(f"/build/{arch}/devc-tpm", files)
                options = [call for call in self.calls() if call[0] == "mkqnximage"][-1]
                self.assertIn(f"--arch={arch}", options)
                sdk_mode = "default" if mode in ("bios", "raw") else mode
                self.assertIn(f"--boot-mode={sdk_mode}", options)
                startup = (vm / "local/snippets/post_start.custom").read_text()
                self.assertLess(
                    startup.index("\nsignet-measure "), startup.index("\nsignet-gate ")
                )
                self.assertLess(
                    startup.index("\nsignet-gate "), startup.index("\ntabrm ")
                )
                boot_files = (vm / "local/snippets/boot_files.custom").read_text()
                self.assertEqual(boot_files, "")
                if arch == "aarch64le":
                    self.assertIn("devc-tpm -a 0xc000000 -i tis", startup)
                else:
                    self.assertIn("\ndevc-tpm\n", startup)
                if mode == "raw":
                    self.assertIn("\nsignet-tpm tpm2_startup -c", startup)
                    self.assertLess(
                        startup.index("\ndevc-tpm "),
                        startup.index("\nsignet-tpm tpm2_startup -c"),
                    )
                    self.assertLess(
                        startup.index("\nsignet-tpm tpm2_startup -c"),
                        startup.index("\nsignet-measure "),
                    )
                else:
                    self.assertNotIn("tpm2_startup", startup)

    def test_x86_default_secure_and_open_images_keep_typed_services(self):
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
        target = self.root / "target"
        (target / "x86_64/usr/bin").mkdir(parents=True)
        (target / "x86_64/usr/bin/tpm2_getrandom").touch()
        self.env.update(QNX_SDP=str(sdp), SIGNET_TEST_TARGET=str(target), SIGNET_ARCH="x86_64", SIGNET_BOOT_MODE="bios")
        for policy in ("secure", "open"):
            with self.subTest(policy=policy):
                if policy == "secure":
                    self.env.pop("SIGNET_SECPOL", None)
                else:
                    self.env["SIGNET_SECPOL"] = policy
                vm = self.root / policy
                self.env["SIGNET_VM"] = str(vm)
                result = self.run_script("image/build-image.sh")
                self.assertEqual(result.returncode, 0, result.stderr)
                options = [call for call in self.calls() if call[0] == "mkqnximage"][-1]
                self.assertIn("--secpol=" + policy, options)
                self.assertIn("--policy=" + str(REPO / "image/secpol/signet.policy"), options)
                profile = (vm / "local/snippets/profile.custom").read_text()
                self.assertIn("tabrm:/dev/tpmrm0", profile)
                self.assertNotIn("device:/dev/tpm0", profile)
                startup = (vm / "local/snippets/post_start.custom").read_text()
                for line in ("on -T devc_tpm_t -u 70:70 devc-tpm", "on -T signet_measure_t signet-measure /system/etc/signet/measure.list", f"SIGNET_SECPOL={policy} on -T signet_gate_t signet-gate signet-controller", "on -T tabrm_t tabrm -C /system/etc/tabrm.cfg"):
                    self.assertIn(line, startup)
                manifest = (vm / "local/signet-measure.list").read_bytes()
                base = (REPO / "image/etc/signet/measure.list").read_bytes()
                self.assertEqual(manifest, base + (b"10 /proc/boot/secpol.bin\n" if policy == "secure" else b""))
                self.assertEqual((vm / "local/signet-pcrs").read_text(), "sha256:8,9,10,11\n")

    def test_tpm_irq_is_a_valid_sirq_and_matches_the_policy(self):
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
        target = self.root / "target"
        (target / "x86_64/usr/bin").mkdir(parents=True)
        (target / "x86_64/usr/bin/tpm2_getrandom").touch()
        self.env.update(QNX_SDP=str(sdp), SIGNET_TEST_TARGET=str(target), SIGNET_ARCH="x86_64",
                        SIGNET_BOOT_MODE="bios", SIGNET_VM=str(self.root / "irq-vm"))
        for policy, irq, accepted in (("secure", "5", True), ("open", "5", True),
                                      ("secure", "7", False), ("open", "7", False),
                                      ("no", "7", True), ("no", "15", True),
                                      ("no", "0", False), ("no", "16", False),
                                      ("no", "21", False), ("no", "five", False)):
            with self.subTest(policy=policy, irq=irq):
                self.env.update(SIGNET_SECPOL=policy, SIGNET_TPM_IRQ=irq)
                result = self.run_script("image/build-image.sh")
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if not accepted:
                    self.assertEqual(result.returncode, 2, result.stderr)
                    continue
                startup = (self.root / "irq-vm/local/snippets/post_start.custom").read_text()
                self.assertRegex(startup, rf"(?m)^(on -T devc_tpm_t -u 70:70 )?devc-tpm -q {irq}$")

    def test_ssh_ident_variable_reaches_mkqnximage(self):
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
        target = self.root / "target"
        vm = self.root / "vm-ident"
        ident = self.root / "evidence" / "build-ssh-ident.pub"
        ident.parent.mkdir(parents=True)
        ident.write_text("evidence build key\n")
        # The evidence form: the ident is staged at a fixed relative path under the
        # VM (mkqnximage runs from $VM), so the recorded path is identical everywhere.
        staged = vm / "local" / "build-ssh-ident.pub"
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(ident.read_text())
        self.env.update(
            QNX_SDP=str(sdp),
            SIGNET_TEST_TARGET=str(target),
            SIGNET_VM=str(vm),
            SIGNET_SSH_IDENT="local/build-ssh-ident.pub",
            SIGNET_ARCH="x86_64",
            SIGNET_BOOT_MODE="uefi",
            SIGNET_TPM_BASE="0xc000000",
        )
        tools = target / "x86_64" / "usr/bin"
        tools.mkdir(parents=True, exist_ok=True)
        (tools / "tpm2_getrandom").touch()
        result = self.run_script("image/build-image.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        options = [call for call in self.calls() if call[0] == "mkqnximage"][-1]
        self.assertIn("--ssh-ident=local/build-ssh-ident.pub", options)

    def test_uefi_partition_filename_matches_architecture(self):
        definitions = (REPO / "image/snippets/definitions.~99.signet").read_text()
        for arch, filename in (("x86_64", "BOOTx64"), ("aarch64le", "BOOTAA64")):
            with self.subTest(arch=arch):
                result = subprocess.run(
                    [
                        "cc",
                        "-E",
                        "-P",
                        "-x",
                        "c",
                        "-DIMAGE_TYPE_uefi",
                        f"-DOPT_ARCH_{arch}",
                        "-",
                    ],
                    input=definitions + "\nEFI/BOOT/BOOTx64.EFI=output/ifs.bin\n",
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout.strip(), f"EFI/BOOT/{filename}.EFI=output/ifs.bin"
                )


if __name__ == "__main__":
    unittest.main()
