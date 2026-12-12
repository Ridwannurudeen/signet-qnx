# Stock guest: quote files from one run

One run of a Linux guest with an upstream kernel, driver and tools under the QNX Hypervisor on aarch64, with Signet's
`vdev tpm-tis` at `70ff94e`. How it was built and run: [examples/stock-guest](../../examples/stock-guest/).
These are quote files, checked with stock tools, not a Signet evidence bundle.

| File | What it is |
|---|---|
| `console.log` | An excerpt of the guest's serial console: lines selected in order and unchanged, with the boot lines between them left out. It holds the kernel's own `tpm_tis` line, the PCR read and the `STOCK_ARTIFACT` lines the files below were decoded from |
| `checkquote.log` | The output of the stock `tpm2_checkquote` 5.6 on the build machine, and the closing line of the host script |
| `guest.conf` | The `qvm` configuration of the run, with its nonce and backend filled in |
| `ak.pem`, `ak.name` | The attestation key the guest created and printed |
| `quote.msg`, `quote.sig`, `quote.pcrs` | The quote over sha256 PCRs 0-10, its signature and the PCR values |
| `nonce.hex` | The nonce the build machine chose, as the guest quoted it |

Re-check from a clone:

```bash
E=evidence/stock-guest
tpm2_checkquote -u $E/ak.pem -m $E/quote.msg -s $E/quote.sig -f $E/quote.pcrs -g sha256 -q $(cat $E/nonce.hex)
```

The PCRs are all zero because nothing was measured in this guest, and the backend was swtpm on
the build machine, so this shows the guest's driver, tools and quote working through Signet's
device; it shows no measured boot and no host chain.
