# Signet codelabs (QNX Codelabs format)

Codelab entries in the QNX Codelabs format:

- [Write a QNX Hypervisor virtual device](../markdown/write-qnx-hypervisor-virtual-device/write-qnx-hypervisor-virtual-device.md),
  the tutorial submitted to `qnx/codelabs`, pinned to `2f5ed85`
- [TPM measured boot on QNX](../markdown/signet-tpm-measured-boot/signet-tpm-measured-boot.md)
- Earlier virtual-device walkthrough, pinned to `d76cb3f`:
  [Give a QNX Hypervisor 8.0 guest a virtual TPM](../markdown/signet-hypervisor-vtpm-vdev/signet-hypervisor-vtpm-vdev.md)

The measured-boot codelab follows the Signet source tree it ships in. Its default BIOS path
was walked in QEMU on an earlier commit; the commands changed since are checked against this
tree's scripts by `tests/test_codelab_host_preparation.py` but have not been walked again in
full, and its optional firmware section has not been walked. The earlier virtual-device
walkthrough pins the implementation commit for the revised guest startup in its setup section;
an earlier walk of it is not evidence that the revised walkthrough was repeated in full. It is
marked published, dated 2026-12-11, with a duration on each step. The submitted tutorial pins
`2f5ed85` and has a duration on each step; its commands were checked against `cecc66e`, whose
vdev, daemon and host sources are identical at `2f5ed85`; its image sources and
`src/measure/signet-measure.c` differ from `2f5ed85` only in comments. The measured-boot
codelab is a draft and has no publication date yet.
The step-by-step lab in [`codelab.md`](codelab.md) remains available as the standalone
walkthrough.
