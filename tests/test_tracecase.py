import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import random
from struct import pack
import tempfile
import unittest
from unittest.mock import patch

from tracecase.case import scan, verify, digest, linked
from tracecase.examine import PNG, MAX_PNG, offsets, identify, extract_png
from tracecase.demo import create_demo, swatch, chunk


class ByteTests(unittest.TestCase):
    def test_headers(self):
        for prefix, kind, ext in [(PNG, "PNG", "PNG"), (b"\xff\xd8\xff", "JPEG", "jpeg"),
                (b"GIF89a", "GIF", "gif"), (b"%PDF-", "PDF", "pdf"),
                (b"PK\x03\x04", "ZIP", "docx"), (b"SQLite format 3\0", "SQLite", "db"),
                (b"\x1f\x8b\x08", "GZIP", "gz"), (b"7z\xbc\xaf\x27\x1c", "7-Zip", "7z"),
                (b"MM\x00*", "TIFF", "tif"), (b"BM", "BMP", "bmp")]:
            with self.subTest(kind=kind):
                self.assertEqual(identify(prefix, "a." + ext), (kind, "consistent"))
                self.assertEqual(identify(prefix, "a.txt"), (kind, "mismatch"))
                self.assertEqual(identify(prefix, "a")[1], "no suffix")
        self.assertEqual(identify(b"hello", "a.jpg"), ("Unknown", "undetermined"))

    def test_overlap(self):
        self.assertEqual(list(offsets(io.BytesIO(b"aaaaa"), [b"aaa"], 2)), [(0,0), (0,1), (0,2)])

    def test_against_naive_oracle(self):
        rng = random.Random(71)
        for size in range(40):
            buf = bytes(rng.choice(b"abc") for _ in range(size))
            terms = [b"a", b"aa", b"bac", b"abcba", b"c"]
            expected = [(i, j) for i,t in enumerate(terms) for j in range(size) if buf.startswith(t, j)]
            for k in (1, 2, 3, 4, 7, 16):
                self.assertEqual(sorted(offsets(io.BytesIO(buf), terms, k)), expected)

    def test_png_exact_range(self):
        image = swatch()
        self.assertEqual(extract_png(io.BytesIO(b"junk" + image + b"extra"), 4), image)

    def test_broken_png(self):
        image = swatch()
        for broken in [image[:-1], image[:11], image[:35] + b"fake", image[:-5] + b"bad!!",
                       image[:33] + chunk(b"IEND", b""), image[:33] + image[8:],
                       PNG + chunk(b"IDAT", b"xx"), b"bad"]:
            with self.assertRaises(ValueError):
                extract_png(io.BytesIO(broken), 0)

    def test_png_allocation_limit(self):
        with self.assertRaisesRegex(ValueError, "size limit"):
            extract_png(io.BytesIO(PNG + pack(">I", MAX_PNG) + b"IHDR"), 0)

    def test_reparse_flag(self):
        class Entry:
            st_mode = 0o100644
            st_file_attributes = 0x400
        self.assertTrue(linked(Entry()))


class CaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.source, self.case = self.base / "input", self.base / "case"
        self.source.mkdir()

    def run_case(self, data=b"abc", terms=()):
        (self.source / "a").write_bytes(data)
        return scan(self.source, self.case, terms)

    def test_known_digest_and_no_source_write(self):
        f = self.source / "a"
        f.write_bytes(b"abc")
        before = f.stat().st_mtime_ns
        data, anchor = scan(self.source, self.case)
        item = data["entries"][0]
        self.assertEqual(item["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual((self.case/item["copy"]).read_bytes(), b"abc")
        self.assertEqual((f.read_bytes(), f.stat().st_mtime_ns), (b"abc", before))
        self.assertEqual(verify(self.case, anchor), [])

    def test_empty_directory(self):
        data, ref = scan(self.source, self.case)
        self.assertEqual(data["entries"], [])
        self.assertEqual(verify(self.case, ref), [])

    def test_unicode_byte_offsets(self):
        term = "\u4e2d"
        data, _ = self.run_case(("a" + term * 2).encode(), [term, term])
        self.assertEqual(data["entries"][0]["hits"], [dict(term=term, count=2, offsets=[1,4])])

    def test_offset_cap_preserves_count(self):
        data, _ = self.run_case(b"A" * 101, ["AA"])
        hit = data["entries"][0]["hits"][0]
        self.assertEqual((hit["count"], hit["offsets"]), (100, list(range(50))))

    def test_candidate_cap(self):
        data, _ = self.run_case(b"x" + PNG * 130)
        item = data["entries"][0]
        self.assertEqual((len(item["rejected"]), item["skipped_candidates"]), (128, 2))

    def test_term_limits(self):
        for terms in [[""], ["x"*257], list("abcdefghijklmnopq")]:
            with self.assertRaises(ValueError):
                scan(self.source, self.case, terms)
        self.assertFalse(self.case.exists())

    def test_refuse_nested_and_existing(self):
        for output in (self.source/"new"/"nested", self.source, self.base):
            with self.assertRaises(ValueError):
                scan(self.source, output)
        self.assertFalse(list(self.source.iterdir()))

    def test_failure_does_not_seal(self):
        with patch("tracecase.case.digest", return_value="wrong"):
            with self.assertRaisesRegex(ValueError, "Copy verification failed"):
                self.run_case()
        self.assertFalse((self.case / "manifest.json").exists())
        self.assertTrue(verify(self.case))

    def test_changed_input_detected(self):
        real = os.fstat
        def change(fd):
            result = real(fd)
            if change.called:
                return result
            change.called = True
            class Modified:
                st_dev, st_ino = result.st_dev, result.st_ino
                st_size, st_mtime_ns = result.st_size + 1, result.st_mtime_ns
            return Modified()
        change.called = False
        with patch("tracecase.case.os.fstat", side_effect=change):
            with self.assertRaisesRegex(ValueError, "Source changed"):
                self.run_case()
        self.assertFalse((self.case / "manifest.json").exists())

    def test_changed_removed_added(self):
        _, ref = self.run_case()
        (self.case / "objects/E0001.bin").write_bytes(b"abd")
        (self.case / "timeline.csv").unlink()
        (self.case / "extra.txt").write_text("other")
        self.assertCountEqual(verify(self.case, ref),
            ["Changed file: objects/E0001.bin", "Missing file: timeline.csv", "Unexpected file: extra.txt"])

    def test_anchor_detects_rewritten_manifest(self):
        _, ref = self.run_case()
        f = self.case / "review.html"
        f.write_text("other")
        m = self.case / "manifest.json"
        record = json.loads(m.read_bytes())
        record["files"]["review.html"] = digest(f)
        m.write_text(json.dumps(record))
        self.assertEqual(verify(self.case), [])
        self.assertIn("external reference", verify(self.case, ref)[0])

    def test_unsafe_manifest_path_not_followed(self):
        self.run_case()
        m = self.case / "manifest.json"
        record = json.loads(m.read_bytes())
        record["files"]["../input/a"] = digest(self.source/"a")
        m.write_text(json.dumps(record))
        self.assertIn("Missing file: ../input/a", verify(self.case))

    def test_escaping_and_tie_order(self):
        for name in ("=1+2", "a&b"):
            p = self.source / name
            p.write_bytes(b"hello")
            os.utime(p, (1700000000, 1700000000))
        scan(self.source, self.case, ["<script>"], examiner="</script>")
        page = (self.case / "review.html").read_text(encoding="utf-8")
        self.assertIn("a&amp;b", page)
        self.assertIn("&lt;/script&gt;", page)
        self.assertEqual(page.count("<script>"), 1)
        with (self.case / "timeline.csv").open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["path"] for r in rows], ["'=1+2", "a&b"])

    def test_demo_findings(self):
        root = self.base / "fixture"
        create_demo(root)
        data, anchor = scan(root, self.case, ["ORCHID"])
        items = {i["path"]: i for i in data["entries"]}
        self.assertEqual(len(items), 8)
        self.assertEqual(data["duplicate_groups"], [["E0002", "E0005"], ["E0003", "E0004"]])
        self.assertEqual([i["path"] for i in items.values() if i["suffix_check"] == "mismatch"],
                         ["assets/invoice.txt"])
        self.assertEqual({k: v["hits"][0]["offsets"] for k,v in items.items() if v["hits"]},
            {"archive/brief-copy.txt": [9,40], "notes/brief.txt": [9,40], "notes/transfer.log": [1048573]})
        carrier = items["archive/block.raw"]
        self.assertEqual([(r["offset"],r["reason"]) for r in carrier["rejected"]], [(8192,"CRC mismatch")])
        self.assertEqual(len(carrier["recovered"]), 1)
        recovered = carrier["recovered"][0]
        self.assertEqual(recovered["offset"], 4096)
        self.assertEqual((self.case/recovered["file"]).read_bytes(), (root/"assets/swatch.png").read_bytes())
        self.assertEqual(verify(self.case, anchor), [])


if __name__ == "__main__":
    unittest.main()
