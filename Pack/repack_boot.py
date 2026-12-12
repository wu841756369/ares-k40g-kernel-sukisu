#!/usr/bin/env python3
"""Repack an Android boot image (header v2) keeping the stock ramdisk and dtb.

Usage: repack_boot.py <stock_boot.img> <image_dir> <out.img>
   <image_dir> must contain Image.gz-dtb / Image.gz / Image
"""
import hashlib
import os
import struct
import sys

PAGE = 2048
HDR_V2_SIZE = 1660


def read_header(d):
    if d[:8] != b"ANDROID!":
        raise SystemExit("not an android boot image")
    u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]
    u64 = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
    h = {
        "kernel_size": u32(8),
        "kernel_addr": u32(12),
        "ramdisk_size": u32(16),
        "ramdisk_addr": u32(20),
        "second_size": u32(24),
        "second_addr": u32(28),
        "tags_addr": u32(32),
        "page_size": u32(36),
        "header_version": u32(40),
        "os_version": d[44:48],
        "name": d[48:64],
        "cmdline": d[64:576],
        "id": d[576:608],
        "extra_cmdline": d[608:1152],
        "recovery_dtbo_size": u32(1632),
        "recovery_dtbo_offset": u64(1636),
        "header_size": u32(1644),
        "dtb_size": u32(1648),
        "dtb_addr": u64(1652),
    }
    return h


def split(d, h):
    ps = h["page_size"] or PAGE
    off = ps
    out = {}
    for key, size_key in (("kernel", "kernel_size"), ("ramdisk", "ramdisk_size"),
                          ("second", "second_size")):
        n = h[size_key]
        out[key] = d[off:off + n]
        off += (n + ps - 1) // ps * ps
    if h["recovery_dtbo_size"]:
        off = (off + ps - 1) // ps * ps
        out["recovery_dtbo"] = d[off:off + h["recovery_dtbo_size"]]
        off += (h["recovery_dtbo_size"] + ps - 1) // ps * ps
    if h["dtb_size"]:
        off = (off + ps - 1) // ps * ps
        out["dtb"] = d[off:off + h["dtb_size"]]
    return out


def pad(b, ps):
    return b + b"\x00" * ((-len(b)) % ps)


def main():
    stock_path, image_dir, out_path = sys.argv[1:4]
    dtb_override = sys.argv[4] if len(sys.argv) > 4 else None
    total_size = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    with open(stock_path, "rb") as f:
        d = f.read()
    h = read_header(d)
    parts = split(d, h)
    ps = h["page_size"] or PAGE

    kernel = None
    # The stock boot.img carries the DTB in its own section, so we must use the
    # plain gzip stream here. Image.gz-dtb would embed a second, differently
    # built DTB inside the kernel section and confuse the bootloader/kernel.
    for cand in ("Image.gz", "Image.gz-dtb", "Image"):
        p = os.path.join(image_dir, cand)
        if os.path.isfile(p):
            kernel = open(p, "rb").read()
            print("kernel source:", cand, len(kernel))
            break
    if not kernel:
        raise SystemExit("no Image found in " + image_dir)

    header = bytearray(HDR_V2_SIZE)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<I", header, 8, len(kernel))
    struct.pack_into("<I", header, 12, h["kernel_addr"])
    struct.pack_into("<I", header, 16, len(parts["ramdisk"]))
    struct.pack_into("<I", header, 20, h["ramdisk_addr"])
    struct.pack_into("<I", header, 24, len(parts.get("second", b"")))
    struct.pack_into("<I", header, 28, h["second_addr"])
    struct.pack_into("<I", header, 32, h["tags_addr"])
    struct.pack_into("<I", header, 36, h["page_size"])
    struct.pack_into("<I", header, 40, h["header_version"])
    header[44:48] = h["os_version"]
    header[48:64] = h["name"]
    header[64:576] = h["cmdline"]
    header[608:1152] = h["extra_cmdline"]
    dtbo = parts.get("recovery_dtbo", b"")
    struct.pack_into("<I", header, 1632, len(dtbo))
    struct.pack_into("<Q", header, 1636, h["recovery_dtbo_offset"] if dtbo else 0)
    struct.pack_into("<I", header, 1644, HDR_V2_SIZE)
    dtb = parts.get("dtb", b"")
    if dtb_override:
        dtb = open(dtb_override, "rb").read()
        print("dtb override:", dtb_override, len(dtb))
    struct.pack_into("<I", header, 1648, len(dtb))
    struct.pack_into("<Q", header, 1652, h["dtb_addr"] if dtb else 0)

    sha = hashlib.sha1()
    for chunk, size_key in ((kernel, "kernel"), (parts["ramdisk"], "ramdisk"),
                            (parts.get("second", b""), "second")):
        sha.update(chunk)
        sha.update(struct.pack("<I", len(chunk)))
    if h["header_version"] >= 1:
        sha.update(dtbo)
        sha.update(struct.pack("<I", len(dtbo)))
    if h["header_version"] >= 2:
        sha.update(dtb)
        sha.update(struct.pack("<I", len(dtb)))
    header[576:596] = sha.digest()

    blob = bytearray()
    blob += pad(bytes(header), ps)
    blob += pad(kernel, ps)
    blob += pad(parts["ramdisk"], ps)
    blob += pad(parts.get("second", b""), ps)
    if dtbo:
        blob += pad(b"", ps)
        blob += pad(dtbo, ps)
    if dtb:
        blob += pad(b"", ps)
        blob += pad(dtb, ps)
    blob = pad(bytes(blob), ps)

    if total_size and total_size > len(blob):
        # keep the exact partition footprint (MTK boot partition is 128 MiB).
        # everything past the payload is zeroed on purpose: this removes both the
        # stale vbmeta blob and the AVB footer, so the bootloader does not try to
        # verify a hash that belongs to the old kernel.
        blob = blob + b"\x00" * (total_size - len(blob))
        print("padded to %d bytes (partition size), avb footer cleared" % total_size)

    with open(out_path, "wb") as f:
        f.write(blob)
    print("wrote %s (%d bytes) kernel=%d ramdisk=%d dtb=%d"
          % (out_path, len(blob), len(kernel), len(parts["ramdisk"]), len(dtb)))
    print("footer(64):", bytes(blob[-64:]).hex()[:32], "->",
          "AVB present" if bytes(blob[-64:-60]) == b"AVBf" else "no AVB footer")

    chk = read_header(blob)
    print("verify: header_version=%d kernel=%d ramdisk=%d dtb=%d cmdline=%r"
          % (chk["header_version"], chk["kernel_size"], chk["ramdisk_size"],
             chk["dtb_size"], chk["cmdline"].split(b"\x00")[0].decode()))


if __name__ == "__main__":
    main()
