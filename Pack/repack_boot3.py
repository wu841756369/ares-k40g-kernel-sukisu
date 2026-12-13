#!/usr/bin/env python3
"""Repack an Android boot image (header v2) keeping stock ramdisk/dtb AND the
stock AVB tail (embedded vbmeta + AVB footer).

New variant of repack_boot.py: instead of zeroing everything after the payload
(which makes the MTK bootloader reject the image), it relocates the stock
vbmeta blob and rewrites the AVB footer, so the resulting image is structurally
identical to the stock one.

Usage:
  repack_boot3.py <stock_boot.img> <image_dir> <out.img> [dtb_override] [total_size]
"""
import hashlib
import os
import struct
import sys

PAGE = 2048
HDR_V2_SIZE = 1660


def align(n, a=PAGE):
    return (n + a - 1) // a * a


def read_header(d):
    if d[:8] != b"ANDROID!":
        raise SystemExit("not an android boot image")
    u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]
    u64 = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
    return {
        "kernel_size": u32(8), "kernel_addr": u32(12),
        "ramdisk_size": u32(16), "ramdisk_addr": u32(20),
        "second_size": u32(24), "second_addr": u32(28),
        "tags_addr": u32(32), "page_size": u32(36),
        "header_version": u32(40), "os_version": d[44:48],
        "name": d[48:64], "cmdline": d[64:576], "id": d[576:608],
        "extra_cmdline": d[608:1632],
        "recovery_dtbo_size": u32(1632), "recovery_dtbo_offset": u64(1636),
        "header_size": u32(1644), "dtb_size": u32(1648), "dtb_addr": u64(1652),
    }


def split_payload(d, h):
    ps = h["page_size"] or PAGE
    off = ps
    out = {"header_blob": d[:ps]}
    out["kernel"] = d[off:off + h["kernel_size"]]
    off += align(h["kernel_size"], ps)
    out["ramdisk"] = d[off:off + h["ramdisk_size"]]
    off += align(h["ramdisk_size"], ps)
    out["second"] = d[off:off + h["second_size"]]
    off += align(h["second_size"], ps)
    out["recovery_dtbo"] = b""
    if h["recovery_dtbo_size"]:
        off = align(off, ps)
        out["recovery_dtbo"] = d[off:off + h["recovery_dtbo_size"]]
        off += align(h["recovery_dtbo_size"], ps)
    if h["dtb_size"]:
        off = align(off, ps)
        out["dtb"] = d[off:off + h["dtb_size"]]
        off += h["dtb_size"]
    out["payload_end"] = off
    out["payload_padded"] = align(off, ps)
    return out


def build_header(h, kernel, ramdisk, dtb, dtbo, second, cmdline_suffix=""):
    header = bytearray(HDR_V2_SIZE)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<I", header, 8, len(kernel))
    struct.pack_into("<I", header, 12, h["kernel_addr"])
    struct.pack_into("<I", header, 16, len(ramdisk))
    struct.pack_into("<I", header, 20, h["ramdisk_addr"])
    struct.pack_into("<I", header, 24, len(second))
    struct.pack_into("<I", header, 28, h["second_addr"])
    struct.pack_into("<I", header, 32, h["tags_addr"])
    struct.pack_into("<I", header, 36, h["page_size"])
    struct.pack_into("<I", header, 40, h["header_version"])
    header[44:48] = h["os_version"]
    header[48:64] = h["name"]
    if cmdline_suffix:
        cmd = h["cmdline"].split(b"\x00")[0] + b" " + cmdline_suffix.encode()
        header[64:576] = cmd.ljust(512, b"\x00")[:512]
    else:
        header[64:576] = h["cmdline"]
    header[608:1632] = h["extra_cmdline"]
    struct.pack_into("<I", header, 1632, len(dtbo))
    struct.pack_into("<Q", header, 1636, h["recovery_dtbo_offset"] if dtbo else 0)
    struct.pack_into("<I", header, 1644, HDR_V2_SIZE)
    struct.pack_into("<I", header, 1648, len(dtb))
    struct.pack_into("<Q", header, 1652, h["dtb_addr"] if dtb else 0)

    sha = hashlib.sha1()
    for chunk in (kernel, ramdisk, second):
        sha.update(chunk)
        sha.update(struct.pack("<I", len(chunk)))
    if h["header_version"] >= 1:
        sha.update(dtbo)
        sha.update(struct.pack("<I", len(dtbo)))
    if h["header_version"] >= 2:
        sha.update(dtb)
        sha.update(struct.pack("<I", len(dtb)))
    header[576:596] = sha.digest()
    return bytes(header)


def main():
    stock_path, image_dir, out_path = sys.argv[1:4]
    dtb_override = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else None
    total_size = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] else 0
    cmdline_suffix = sys.argv[6] if len(sys.argv) > 6 else ""

    d = open(stock_path, "rb").read()
    h = read_header(d)
    ps = h["page_size"] or PAGE
    parts = split_payload(d, h)

    kernel = None
    for cand in ("Image.gz", "Image.gz-dtb", "Image"):
        p = os.path.join(image_dir, cand)
        if os.path.isfile(p):
            kernel = open(p, "rb").read()
            print("kernel source: %s (%d bytes)" % (cand, len(kernel)))
            break
    if not kernel:
        raise SystemExit("no Image found in " + image_dir)

    ramdisk = parts["ramdisk"]
    dtb = parts["dtb"]
    if dtb_override:
        dtb = open(dtb_override, "rb").read()
        print("dtb override: %s (%d bytes)" % (dtb_override, len(dtb)))

    header = build_header(h, kernel, ramdisk, dtb, parts["recovery_dtbo"], parts["second"],
                          cmdline_suffix)

    payload = bytearray()
    payload += header + b"\x00" * (align(len(header), ps) - len(header))
    for chunk in (kernel, ramdisk, parts["second"], parts["recovery_dtbo"], dtb):
        if not chunk:
            continue
        payload += b"\x00" * (align(len(payload), ps) - len(payload))
        payload += chunk
    payload += b"\x00" * (align(len(payload), ps) - len(payload))
    new_padded = len(payload)

    # --- stock AVB tail ---
    footer = d[-64:]
    has_avb = footer[:4] == b"AVBf"
    vb_off = vb_size = 0
    vbmeta = b""
    if has_avb:
        vb_off = struct.unpack(">Q", footer[20:28])[0]
        vb_size = struct.unpack(">Q", footer[28:36])[0]
        vbmeta = d[vb_off:vb_off + vb_size]
    stock_padded = parts["payload_padded"]

    final_size = total_size or len(d)

    out = bytearray(payload)
    if has_avb:
        # keep the same gap (one page) between payload and vbmeta as stock
        new_vb_off = align(len(out), ps) + ps
        out += b"\x00" * (new_vb_off - len(out))
        out += vbmeta
        print("vbmeta relocated: %d -> %d (%d bytes)" % (vb_off, new_vb_off, vb_size))
        if len(out) > final_size - 64:
            raise SystemExit("payload+vbmeta exceeds partition size")
        out += b"\x00" * (final_size - 64 - len(out))
        new_footer = bytearray(footer)
        struct.pack_into(">Q", new_footer, 12, new_padded)
        struct.pack_into(">Q", new_footer, 20, new_vb_off)
        out += new_footer
        print("footer updated: original_image_size=%d vbmeta_offset=%d" % (new_padded, new_vb_off))
    else:
        if len(out) > final_size:
            raise SystemExit("payload exceeds partition size")
        out += b"\x00" * (final_size - len(out))

    with open(out_path, "wb") as f:
        f.write(out)

    print("wrote %s (%d bytes) kernel=%d ramdisk=%d dtb=%d payload_padded=%d (stock %d)"
          % (out_path, len(out), len(kernel), len(ramdisk), len(dtb), new_padded, stock_padded))

    chk = read_header(bytes(out))
    print("verify: hdr_v=%d kernel=%d ramdisk=%d dtb=%d cmdline=%r"
          % (chk["header_version"], chk["kernel_size"], chk["ramdisk_size"],
             chk["dtb_size"], chk["cmdline"].split(b"\x00")[0].decode()))


if __name__ == "__main__":
    main()
