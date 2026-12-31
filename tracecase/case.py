"""Logical acquisition. A manifest is published only after all checks succeed."""
from collections import defaultdict
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from . import __version__
from .examine import BLOCK, examine
from .review import render


def clock():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def utc(ns):
    seconds, fraction = divmod(ns, 1_000_000_000)
    date = datetime.fromtimestamp(seconds, timezone.utc)
    return f"{date:%Y-%m-%dT%H:%M:%S}.{fraction:09d}Z"


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(BLOCK), b""):
            h.update(chunk)
    return h.hexdigest()


def linked(s):
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)


def walk(folder, root, skips):
    for p in sorted(folder.iterdir(), key=lambda x: x.name):
        s = p.lstat()
        if linked(s):
            reason = "link or reparse point"
        elif stat.S_ISDIR(s.st_mode):
            yield from walk(p, root, skips)
            continue
        elif stat.S_ISREG(s.st_mode):
            yield p
            continue
        else:
            reason = "non-regular file"
        skips.append({"path": p.relative_to(root).as_posix(), "reason": reason})


def stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns


def acquire(src, dest):
    before = src.lstat()
    if linked(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError("Source type changed during acquisition")
    h = sha256()
    with src.open("rb") as f, dest.open("xb") as g:
        if stamp(before) != stamp(os.fstat(f.fileno())):
            raise ValueError("Source changed before copying")
        for chunk in iter(lambda: f.read(BLOCK), b""):
            h.update(chunk)
            g.write(chunk)
        after = os.fstat(f.fileno())
    if stamp(before) != stamp(after) or stamp(after) != stamp(src.lstat()):
        raise ValueError("Source changed during acquisition")
    if dest.stat().st_size != before.st_size or digest(dest) != h.hexdigest():
        raise ValueError("Copy verification failed")
    return dict(sha256=h.hexdigest(), size=before.st_size, mtime_ns=before.st_mtime_ns,
                modified_utc=utc(before.st_mtime_ns), copy="objects/" + dest.name)


def csv_text(s):
    # Neutralize spreadsheet formula prefixes. case.json retains exact original paths.
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s[:1] in ("\t", "\r", "\n") else s


def save_json(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=True, sort_keys=True)
        f.write("\n")


def scan(source, output, terms=(), case_id="LAB-01", examiner="Unspecified"):
    source, output = Path(source), Path(output)
    if linked(source.lstat()) or not source.is_dir():
        raise ValueError("Choose a regular directory as the source")
    source = source.resolve(strict=True)
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new output folder. Existing cases are never overwritten.")
    output = output.resolve()
    if source == output or source in output.parents:
        raise ValueError("The case folder must be outside the source tree")
    terms = list(dict.fromkeys(terms))
    if len(terms) > 16 or any(not 1 <= len(t.encode("utf-8")) <= 256 for t in terms):
        raise ValueError("Supply at most 16 distinct search terms of 1 to 256 UTF-8 bytes")
    if not case_id.strip() or not examiner.strip():
        raise ValueError("Case ID and examiner must be nonempty")
    output.mkdir(parents=True, exist_ok=False)
    objects, carved = output / "objects", output / "carved"
    objects.mkdir()
    carved.mkdir()
    items, skips, events = [], [], []
    def record(action, **kw):
        events.append(dict(time=clock(), action=action, **kw))
    record("opened", examiner=examiner, case_id=case_id)
    groups = defaultdict(list)
    for n, p in enumerate(walk(source, source, skips), 1):
        key = f"E{n:04d}"
        name = p.relative_to(source).as_posix()
        target = objects / (key + ".bin")
        item = dict(id=key, path=name, **acquire(p, target))
        groups[item["sha256"]].append(key)
        items.append(item)
        record("copy verified", id=key, sha256=item["sha256"])
    record("acquisition complete", skipped=len(skips), files=len(items))
    for item in items:
        item.update(examine(output / item["copy"], item["path"], item["id"], terms, carved))
        record("examined", id=item["id"], recovered=len(item["recovered"]))
    duplicates = [ids for ids in groups.values() if len(ids) > 1]
    timeline = sorted(items, key=lambda i: (i["mtime_ns"], i["id"]))
    with (output / "timeline.csv").open("x", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["modified_utc", "id", "path", "bytes", "sha256"])
        for i in timeline:
            w.writerow([i["modified_utc"], i["id"], csv_text(i["path"]), i["size"], i["sha256"]])
    record("analysis complete")
    data = dict(version=__version__, case_id=case_id, examiner=examiner,
                source_label=source.name, terms=terms, entries=items,
                duplicate_groups=duplicates, skipped=skips, events=events,
                total_bytes=sum(i["size"] for i in items))
    save_json(output / "case.json", data)
    (output / "review.html").write_text(render(data, timeline), encoding="utf-8", errors="backslashreplace")
    expected = {i["copy"]: i["sha256"] for i in items}
    expected.update({c["file"]: c["sha256"] for i in items for c in i["recovered"]})
    for name in ("case.json", "timeline.csv", "review.html"):
        expected[name] = digest(output / name)
    for name, value in expected.items():
        if digest(output / name) != value:
            raise ValueError(f"Pre-seal verification failed for {name}")
    manifest = output / "manifest.json"
    save_json(manifest, dict(format=1, algorithm="SHA-256", files=expected))
    return data, digest(manifest)


def verify(folder, anchor=None):
    """Hash only enumerated regular files. Manifest entries never become input paths."""
    root = Path(folder)
    if linked(root.lstat()) or not root.is_dir():
        raise ValueError("Invalid case folder")
    manifest = root / "manifest.json"
    if not manifest.exists():
        return ["Missing manifest. This case is incomplete."]
    s = manifest.lstat()
    if linked(s) or not stat.S_ISREG(s.st_mode):
        return ["Invalid manifest type"]
    raw = manifest.read_bytes()
    if anchor is not None and sha256(raw).hexdigest() != anchor.strip().lower():
        return ["Manifest digest differs from the external reference"]
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("format") != 1
            or data.get("algorithm") != "SHA-256" or not isinstance(data.get("files"), dict)):
        raise ValueError("Invalid manifest format")
    expected = data["files"]
    if not {"case.json", "timeline.csv", "review.html"} <= set(expected):
        return ["Required report absent from manifest"]
    skips, checked, errors = [], set(), []
    for p in walk(root, root, skips):
        name = p.relative_to(root).as_posix()
        if name == "manifest.json":
            continue
        checked.add(name)
        if name not in expected:
            errors.append("Unexpected file: " + name)
        elif digest(p) != expected[name]:
            errors.append("Changed file: " + name)
    errors.extend("Unsupported entry: " + x["path"] for x in skips)
    errors.extend("Missing file: " + k for k in sorted(set(expected) - checked))
    return errors
