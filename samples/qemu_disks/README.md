# QEMU Disk Images

Ready-made QEMU payload disks (`fat_payload_{x64,aarch64,riscv64}.{img,qcow2}`)
and `ovmf_vars_x64.fd` are generated on demand rather than checked in as multi-megabyte
binary blobs.

Generate them at any time with:

```bash
bash scripts/check_qemu_disks.sh
# or explicitly:
bash scripts/generate_qemu_disks.sh -f both ./samples/qemu_disks
```
