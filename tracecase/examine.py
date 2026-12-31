"""Streaming byte searches, header identification and contiguous PNG recovery."""
from pathlib import Path
from hashlib import sha256
from struct import unpack
from zlib import crc32

BLOCK = 1024 * 1024
MAX_OFFSETS = 50
MAX_CANDIDATES = 128
MAX_PNG = 16 * 1024 * 1024
PNG = b"\x89PNG\r\n\x1a\n"

# A signature is a lead, not a general file validator. ZIP includes container formats.
HEADERS = (
    ("PNG", (PNG,), {".png", ".apng"}),
    ("JPEG", (b"\xff\xd8\xff",), {".jpg", ".jpeg", ".jpe", ".jfif"}),
    ("GIF", (b"GIF87a", b"GIF89a"), {".gif"}),
    ("PDF", (b"%PDF-",), {".pdf"}),
    ("ZIP", (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
     {".zip", ".docx", ".pptx", ".xlsx", ".jar", ".apk", ".odt", ".ods", ".epub"}),
    ("SQLite", (b"SQLite format 3\0",), {".sqlite", ".sqlite3", ".db", ".db3"}),
    ("GZIP", (b"\x1f\x8b\x08",), {".gz", ".tgz", ".gzip"}),
    ("7-Zip", (b"7z\xbc\xaf\x27\x1c",), {".7z"}),
    ("TIFF", (b"II*\x00", b"MM\x00*"), {".tif", ".tiff"}),
    ("BMP", (b"BM",), {".bmp", ".dib"}),
)


def identify(header, name):
    suffix = Path(name).suffix.lower()
    for kind, prefixes, allowed in HEADERS:
        if header.startswith(prefixes):
            return kind, ("consistent" if suffix in allowed else "mismatch" if suffix else "no suffix")
    return "Unknown", "undetermined"


def offsets(stream, needles, block=BLOCK):
    """Emit (needle index, start byte). The final matched byte belongs to this block."""
    keep = max(map(len, needles)) - 1
    tail, done = b"", 0
    while True:
        chunk = stream.read(block)
        if not chunk:
            break
        window = tail + chunk
        base = done - len(tail)
        for i, term in enumerate(needles):
            start = max(0, len(tail) - len(term) + 1)
            while True:
                pos = window.find(term, start)
                if pos < 0:
                    break
                yield i, base + pos
                start = pos + 1
        done += len(chunk)
        tail = window[-keep:] if keep else b""


def extract_png(stream, at):
    """Validate a bounded subset of PNG framing. No image data is decoded."""
    stream.seek(at)
    if stream.read(8) != PNG:
        raise ValueError("signature")
    data = bytearray(PNG)
    seen_idat = ended_idat = False
    for step in range(8192):
        prefix = stream.read(8)
        if len(prefix) != 8:
            raise ValueError("truncated header")
        size, tag = unpack(">I4s", prefix)
        if len(data) + size + 12 > MAX_PNG:
            raise ValueError("size limit")
        if not tag.isalpha():
            raise ValueError("chunk name")
        body = stream.read(size)
        check = stream.read(4)
        if len(body) != size or len(check) != 4:
            raise ValueError("truncated data")
        if crc32(body, crc32(tag)) != unpack(">I", check)[0]:
            raise ValueError("CRC mismatch")
        data.extend(prefix)
        data.extend(body)
        data.extend(check)
        if step == 0:
            if tag != b"IHDR" or size != 13 or not all(unpack(">II", body[:8])):
                raise ValueError("invalid IHDR")
        elif tag == b"IHDR":
            raise ValueError("repeated IHDR")
        elif tag == b"IDAT":
            if ended_idat:
                raise ValueError("nonconsecutive IDAT")
            seen_idat = True
        elif tag == b"IEND":
            if size or not seen_idat:
                raise ValueError("invalid IEND or missing IDAT")
            return data
        elif seen_idat:
            ended_idat = True
    raise ValueError("chunk limit")


def examine(path, name, item_id, terms, carved_dir):
    hits = [dict(term=t, count=0, offsets=[]) for t in terms]
    needles = [t.encode("utf-8") for t in terms] + [PNG]
    candidates, skipped = [], 0
    with path.open("rb") as src:
        header = src.read(32)
        kind, status = identify(header, name)
        src.seek(0)
        for index, at in offsets(src, needles):
            if index == len(terms):
                # Standalone PNG headers are identified separately. No duplicate copy.
                if at > 0:
                    if len(candidates) < MAX_CANDIDATES:
                        candidates.append(at)
                    else:
                        skipped += 1
            else:
                hit = hits[index]
                hit["count"] += 1
                if hit["count"] <= MAX_OFFSETS:
                    hit["offsets"].append(at)
        carves, rejects = [], []
        for at in candidates:
            try:
                data = extract_png(src, at)
            except ValueError as exc:
                rejects.append(dict(offset=at, reason=str(exc)))
                continue
            dest = carved_dir / f"{item_id}-{at}.png"
            with dest.open("xb") as out:
                out.write(data)
            carves.append(dict(offset=at, size=len(data), sha256=sha256(data).hexdigest(),
                               file="carved/" + dest.name))
    return dict(kind=kind, suffix_check=status, header_hex=header.hex(" "),
                hits=[h for h in hits if h["count"]], recovered=carves,
                rejected=rejects, skipped_candidates=skipped)
