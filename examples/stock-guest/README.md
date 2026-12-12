# A stock Linux guest on Signet's virtual TPM

A Linux guest with an upstream kernel, driver and tools boots under the QNX Hypervisor on aarch64 with Signet's
`vdev tpm-tis`. Its own `tpm_tis` driver finds the TPM. Stock tpm2-tools in the guest read
PCRs and make a quote, and the stock `tpm2_checkquote` verifies that quote on the build host.
Signet wrote none of the guest's kernel, driver or tools. The guest's init script, in this
folder, is ours.

One run was recorded, with the device code at `70ff94e`. Its transcript and quote files are in
[`evidence/stock-guest/`](../../evidence/stock-guest/).

## Files

| File | What it is |
|---|---|
| `guest-linux.conf` | The `qvm` guest configuration. It is the configuration `host/demo-vtpm.sh` writes, plus a `load` of the kernel `Image`, an `fdt load` of the overlay and a `cmdline` with the console and the nonce. `@NONCE@` and `@ENDPOINT@` are filled in per run |
| `tpm-overlay-cells2.dts` | The device-tree overlay that adds the TPM node: `compatible = "tcg,tpm-tis-mmio"`, `reg` at `0x21000000`, length `0x1000`, no interrupt. Signet's device adds no node of its own, so the configuration supplies it. It is written for a root node with two address cells and two size cells, which is what `qvm` generated for this configuration |
| `init` | The guest's `/init`: prints the kernel's TPM lines, reads PCRs 0-10, creates an EK and an AK, quotes over the nonce from the kernel command line, and prints each file as a `STOCK_ARTIFACT <name> <base64>` line on the console |
| `verify-quote.sh` | Host side: decodes the `STOCK_ARTIFACT` lines, checks the nonce and the kernel's `tpm_tis` line, then runs the stock `tpm2_checkquote` |
| `guest-kernel.config` | The kernel options, applied over arm64 `allnoconfig` |

The configuration, overlay, init script and kernel options are the files of the recorded run.
`verify-quote.sh` is the run's script with the path of `tpm2_checkquote` made a setting
(`STOCK_CHECKQUOTE`, default: the one on `PATH`).

## Check the recorded quote

From a clone, with tpm2-tools 5.6 or later:

```bash
E=evidence/stock-guest
tpm2_checkquote -u $E/ak.pem -m $E/quote.msg -s $E/quote.sig -f $E/quote.pcrs -g sha256 -q $(cat $E/nonce.hex)
```

It prints the PCRs and the signature and exits 0. The same check, starting from the console
transcript and decoding the files from it:

```bash
bash examples/stock-guest/verify-quote.sh evidence/stock-guest/console.log /tmp/stock-guest-out $(cat evidence/stock-guest/nonce.hex)
```

Its last line is `STOCK QUOTE VERIFIED (tpm2_checkquote, AK printed by the guest, host nonce ee5d167c...)`.

## Reproduce the run

These are the steps the recorded run took. No third-party source or binary is in this
repository; build the guest from the upstream releases.

1. **Guest kernel.** Linux 7.3.8 from kernel.org, cross-built with the Arm GNU Toolchain
   15.2.rel1 (`aarch64-none-linux-gnu`). Apply `guest-kernel.config` over `allnoconfig`, with
   `CONFIG_INITRAMFS_SOURCE` set to the initramfs of step 2, and build `Image`:

   ```bash
   make ARCH=arm64 CROSS_COMPILE=aarch64-none-linux-gnu- allnoconfig KCONFIG_ALLCONFIG=guest-kernel.config
   make ARCH=arm64 CROSS_COMPILE=aarch64-none-linux-gnu- Image
   ```

   The driver is the kernel's own `tpm_tis` (`CONFIG_TCG_TIS`), polling, with no change.
2. **Guest userland.** busybox 1.37.0 (static), OpenSSL 3.5.10, curl 8.24.0, tpm2-tss 4.1.7
   and tpm2-tools 5.8, cross-built from the signed upstream releases. The initramfs holds
   busybox at `/bin/busybox` with `/bin/sh` linked to it, the `tpm2` tools in `/usr/bin`, their
   libraries in `/lib`, this folder's `init` as `/init`, and a `/dev/console` node.
3. **Overlay.** `dtc -I dts -O dtb -o tpm-overlay.dtb tpm-overlay-cells2.dts` (dtc 1.7 or later).
   To see the root cell sizes `qvm` generates for a configuration, dump its device tree with
   `qvm @guest-linux.conf set fdt-dump-file /data/stock/fdt.dtb dryrun`.
4. **Hypervisor host and backend.** Build the aarch64 Hypervisor host image and
   `vdev-tpm-tis.so` with `image/build-vtpm-images.sh` ([docs/VTPM.md](../../docs/VTPM.md)).
   Start swtpm on the build machine on TCP port 23250 and boot the host, as
   `host/demo-vtpm.sh` does without `SIGNET_STAGE2`. The guest's TPM backend is then
   `10.0.2.2:23250`.
5. **Configuration.** Choose a nonce on the build machine and fill in the configuration:

   ```bash
   NONCE=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
   sed -e "s|@NONCE@|$NONCE|" -e "s|@ENDPOINT@|10.0.2.2:23250|" guest-linux.conf > guest.conf
   ```

6. **Boot.** Copy `Image`, `tpm-overlay.dtb` and `guest.conf` to `/data/stock/` on the host and
   `vdev-tpm-tis.so` to `/data/`. On the host:

   ```bash
   export LD_LIBRARY_PATH=/data:/proc/boot:/system/lib:/system/lib/dll
   qvm @/data/stock/guest.conf
   ```

   The guest console goes to `/data/stock/console.log`. The guest powers off after
   `STOCK GUEST QUOTE READY`.
7. **Verify.** Copy `console.log` to the build machine and run
   `bash verify-quote.sh console.log out "$NONCE"`.

## Expected lines

On the guest console:

```
tpm_tis 21000000.tpm: 2.0 TPM (vendor-id 0x1234, device-id 0x1, rev-id 0)
/sys/class/tpm/tpm0/tpm_version_major: 2
STOCK GUEST QUOTE READY
```

From `verify-quote.sh` on the build machine, after the PCRs and the signature:

```
STOCK QUOTE VERIFIED (tpm2_checkquote, AK printed by the guest, host nonce <nonce>)
```

## Scope

- One run, on aarch64, with the QNX Hypervisor host itself running under QEMU.
- The quote is checked with stock tools, not with Signet's verifier. It verifies under the AK the
  guest created and printed on its console in that run, over the nonce the build machine chose.
- The backend was swtpm on the build machine, reached over TCP. There was no `vtpmd`, no sealed
  state and no host chain for this guest.
- PCRs 0-10 are all zero, because nothing was measured in this guest.
- The TPM node comes from the configuration's overlay, not from the device.
- A guest restart still needs the backend restarted, as for every guest of Signet's device (see
  the Scope section of the [README](../../README.md#scope)).
