"""Build a small, labeled dataset with fixed modification times. No real evidence."""
import os
from pathlib import Path
from struct import pack
from zlib import compress, crc32
from .examine import PNG, BLOCK


def chunk(kind, body):
    return pack(">I", len(body)) + kind + body + pack(">I", crc32(kind + body))


def swatch():
    header = pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0)
    pixels = bytes([0, 18, 45, 61, 35, 173, 158])
    return PNG + chunk(b"IHDR", header) + chunk(b"IDAT", compress(pixels)) + chunk(b"IEND", b"")


def create_demo(source):
    source = Path(source)
    source.mkdir(parents=True, exist_ok=False)
    note = b"Dispatch ORCHID at 09:30 UTC.\nReference ORCHID-17.\n"
    image = swatch()
    broken = bytearray(image)
    broken[-1] ^= 1
    entries = [
        ("notes/brief.txt", note),
        ("assets/swatch.png", image),
        ("archive/brief-copy.txt", note),
        ("assets/invoice.txt", image),
        ("archive/block.raw", b"\0" * 4096 + image + b"\0" * (8192 - 4096 - len(image)) + broken),
        ("notes/transfer.log", b"." * (BLOCK - 3) + b"ORCHID\n"),
        ("notes/empty.txt", b""),
        ("notes/control.txt", b"orchid is lowercase.\n"),
    ]
    for index, (name, data) in enumerate(entries):
        path = source / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        when = 1736931600 + index * 60  # 2025-01-15 09:00 UTC
        os.utime(path, (when, when))
