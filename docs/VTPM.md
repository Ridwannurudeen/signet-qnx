# TPM for a Hypervisor guest

The `vdev/vdev-tpm-tis/` module presents a polled TPM 2.0 FIFO page to a QNX
Hypervisor guest. Signet's `devc-tpm` driver accesses that page. A worker forwards
whole commands to a dedicated backend while the guest polls status.

## Build and run

Source the installed SDP, then build for the outer host architecture:

```bash
. ~/qnx800/qnxsdp-env.sh
make -C vdev/vdev-tpm-tis ARCH=aarch64le
make -C vdev/vdev-tpm-tis test
```

The module is written to `build/$ARCH/vdev-tpm-tis.so`. Copy it to a directory in
the Hypervisor host's `LD_LIBRARY_PATH`. x86_64 builds compile; runtime on
x86_64 Hypervisor hosts is unverified. Give each guest a separate backend process
and persistent state directory. For an external backend:

```text
vdev tpm-tis
    loc 0x21000000
    backend 10.0.2.2:23250
```

For an in-host daemon, use `backend unix:/data/vtpmd-guest-a/backend.sock`.
Start the inner driver with `devc-tpm -i tis -a 0x21000000`. The module requires
one aligned 4 KiB page. It exposes locality 0, byte/halfword/word FIFO transfers,
dynamic burst counts and polling, including halfword burst-count reads at
`0x19`. Transfer-size capability fields advertise legacy transfers up to four
bytes. The device identifier is local to this prototype, without an assigned
vendor identity. It provides no interrupts or additional localities.

Command-ready, locality release and guest teardown cancel pending exchanges and
wipe the command and response buffers. Backend errors return a TPM failure;
malformed FIFO lengths and tags return their corresponding TPM errors. An
uncertain exchange is never resent. Socket I/O has a monotonic deadline and runs
outside the MMIO mutex. Guest restart creates a new qvm process and device.

## Nested demonstration

Use a stopped, dedicated VM allocation and unused SSH/backend ports. Host tools
are the installed SDP with Hypervisor and virtual-device headers, ARM QEMU with
TCG and virtualization support, `ss`, `flock`, `timeout`, OpenSSH, Python with
`os.pidfd_open` and `signal.pidfd_send_signal` on a Linux host, a
signature-verification dependency from [BUILD.md](BUILD.md), and the software TPM
built by `host/build-swtpm.sh`. Set `SIGNET_ARM_TOOLS` to the root containing
`usr/bin/qemu-system-aarch64` and its runtime libraries, and `SIGNET_SWTPM` to the
software TPM executable if they are outside the script's defaults.

```bash
export SIGNET_VM=$HOME/vm-signet-vtpm SIGNET_PORT=2226
export SIGNET_WORK=$SIGNET_VM/quote-trial
bash image/build-vtpm-images.sh
flock "$HOME/qnx-vm.lock" bash host/demo-vtpm.sh --run-only
```

The image builder produces an ARM Hypervisor host with startup `-Q enable`.
The runner boots it with QEMU `virtualization=on,gic-version=3`, and configures
a GICv3 inner guest. The inner image carries Signet's driver, device TCTI and
measurement program plus the installed TPM tools. A fresh nonce is embedded
for the run. After checking its action, the guest starts its TPM through
`signet-measure -S`. Provisioning uses an empty manifest (`/dev/null`) to start the
TPM without extending PCRs, then creates the keys. Attestation measures the selected
Signet files once, reads the PCRs and emits public attestation artifacts through a
dedicated console file. The host compares the live PCR replay with values
predicted from the Signet files packed into the freshly built IFS (and
`image/vtpm-guest.sh`), then verifies the nonce and signature.

An already-started TPM is accepted with a warning that PCRs were not reset: the
external backend starts with `startup-clear` and stays running between provision
and attest. Startup success alone is not evidence that PCRs were zero; the replay
and quote must still match the build-time prediction.

`SIGNET_VTPM_PORT` selects the external backend's TCP port (default 23250).
The demonstration creates fresh per-guest state and leaves evidence in
`SIGNET_WORK`. The runner stops qvm and waits for its exit before stopping the
backend. Persistent supervisors retain process handles and validate executable,
arguments, allocation and pidfile identity before stopping their owned children.
Foreign or replaced pidfiles are retained and make cleanup fail.
Each daemon must remove its own pidfile; a remaining pathname is retained and
makes cleanup fail.

## Host TPM sealed state

Build libtpms and the daemon with the installed SDP and native build tools:

```bash
bash vtpmd/build-qnx.sh aarch64le
```

The build pins libtpms 0.10.2 to its source commit and applies
`vtpmd/libtpms-qnx.patch`. It needs `git`, `make`, a C compiler, pkg-config,
autoconf, automake, libtool and m4, plus internet access for the source checkout.
If autotools are unavailable, the script can extract build dependencies using
`apt-get` and `dpkg-deb`. Build dependencies and output stay under ignored
`build/`; the script does not install into the SDP. Signet's sources use strict
warning flags. The upstream library uses its own warning configuration.

For the in-host backend demonstration:

```bash
export SIGNET_STAGE2=1
bash vtpmd/build-qnx.sh aarch64le
bash image/build-vtpm-images.sh
flock "$HOME/qnx-vm.lock" bash host/demo-vtpm.sh --run-only
```

The outer QEMU exposes a TIS TPM. The QNX host runs Signet's own `devc-tpm`, and
vtpmd connects through `--host-tpm device:/dev/tpm0`. The daemon serves its guest
through a mode-0600 Unix socket inside a mode-0700 state directory, with command
deadlines. A raw `tcp:IPv4:port` host TPM transport is also available.

Each guest needs a distinct `--guest-id`, `--state-dir`, `--socket` and host TPM
`--nv-index`. Initial setup requires `--provision yes`; ordinary restarts omit
it. On a QNX host, place both the state directory and `--pid-file` on a QNX6
filesystem.
Provisioning refuses an existing NV index. Keep the sealed `host-key.bin`,
the encrypted `permanent.bin` bundle and the corresponding host TPM NV index
together. Removing a state file does not create a replacement TPM.

The state key is sealed and unsealed using a salted session with AES-CFB
parameter encryption, whether the session is a salted HMAC session or a PCR
policy session (`--host-pcr-policy`): by design the unsealed key does not cross the
host TPM transport in plaintext. The tests check the policy session by behaviour (unseal
succeeds, and is refused after a host PCR extend); no test inspects the transport bytes. The AES-GCM bundle binds the guest ID, format and host TPM
NV epoch as associated data. A save advances the host NV counter before writing
the replacement bundle. An older bundle of the same guest fails validation;
an interrupted save can leave the guest unavailable and requires recovery by
the trusted host administrator. All libtpms state slots share the same bundle.

The demonstration reads persistent attestation handle `0x81010002` across daemon
reload, tests a cross-guest swap with the same sealed host key, then tests an
older bundle of the same guest and a missing bundle. Each rejection requires its
specific cause and no listener. An unrelated host TPM failure is a negative
control, and the restored newest state must restart and stop successfully.

## Scope

Stage 1 uses a software TPM outside the QNX host over an unencrypted socket.
Stage 2 runs libtpms inside the QNX host; its host TPM is also a software TPM
outside the host, attached through QEMU's TIS device. The host, TPM hierarchy
administration and backend are trusted. The host seal has no PCR policy by
default and uses empty owner authorization; the host-chain run passes
`--host-pcr-policy 8,9,10` so the state key additionally seals to the host's own
measured files. An administrator able to clear the host TPM or
undefine its NV index is outside the rollback boundary. The two-guest run does
not apply the host PCR policy. The vdev cannot signal a guest reset, so the trial
restarts `vtpmd` before each guest boot. A `commandCancel` aborts the guest's
wait and the socket, while a command already delivered to `vtpmd` runs to
completion; an in-flight state-mutating command can still commit.

Physical TPM transport and hardware-backed sealing are unverified. Runtime on
x86_64 Hypervisor hosts is unverified. The reference covers the listed Signet
files, rather than the complete kernel or firmware image. The attestation key
is enrolled from this demonstration without a manufacturer certificate chain.
