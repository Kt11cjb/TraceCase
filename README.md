# TraceCase

TraceCase is a small offline tool for examining an authorized folder of ordinary files.
It makes logical copies, verifies their SHA-256 digests, and examines the copies.
Open `review.html` locally to filter findings, expand paths and inspect byte offsets.
Python 3.9+ with the standard library is sufficient. No package installation, database
server, network service or administrator account is required.

## Try a complete case

Run these commands from the directory containing this README, using a **new** demo path.

```sh
python -m tracecase demo demo
python -m tracecase verify demo/case
```

Open `demo/case/review.html` in a browser. Select **Recovered PNG** and expand
`archive/block.raw`. Expect a candidate at 4096 and a CRC failure at 8192.
Clear the filter and search for `invoice.txt` to see the renamed image.
The complete exercise contains eight files, two duplicate groups, one mismatched
extension and five exact uppercase ORCHID hits. All evidence is synthetic.
The timeline uses fixed UTC times. Event timestamps and the manifest digest vary on every run.

## Analyze a folder

```sh
python -m tracecase scan demo/evidence second-case --case-id LAB-02 --examiner Analyst -k ORCHID -k Dispatch
python -m tracecase verify second-case
```

Keep the printed 64-character SHA-256 digest in an independent, trusted record.
For a stronger check, append `--anchor` and that value to the verify command.
Without the reference, verification only checks local consistency. A person who
edits a file and recalculates the manifest could pass the local check.

- `scan` requires an existing, stable input directory and a new output directory outside it.
  Use a read-only mount or snapshot if metadata preservation matters. Reading can change access times.
  Use a separate destination with enough room for full copies plus carved files and reports.
- `verify` compares every listed file, reports additions and rejects links. Empty directories
  are outside its scope. Exit codes are 0 for success, 1 for integrity findings and 2 for a
  command or processing error. Treat an interrupted run as incomplete. Use a new folder to retry.
- Search is exact and case-sensitive on UTF-8 bytes. Supply up to 16 terms of 1–256 bytes.
  Overlapping matches count. Only the first 50 offsets per term per file are stored.
  The search field on the HTML page filters existing results. It does not rescan evidence.

## Case contents

| Path | Use |
| --- | --- |
| `objects/E*.bin` | One verified copy per source path, including duplicates |
| `carved/` | Structurally checked PNG candidates named by evidence ID and byte offset |
| `case.json` | Relative paths, timestamps, hashes, findings, skipped entries and event log |
| `timeline.csv` | UTC modification times in ascending order. Formula-like paths receive a leading apostrophe |
| `review.html` | Standalone interactive report. No evidence content is executed |
| `manifest.json` | SHA-256 of the copies, recovered files and reports |

Keep cases private. They contain evidence bytes, paths, search terms, timestamps and examiner identifiers.
Never commit a real case to a public repository. Verify a received case before opening its outputs.
Treat recovered content as untrusted.

## Design and limits

- `tracecase/case.py` performs acquisition, duplicate grouping, reporting and verification.
  The source label is just the directory name. Keep the original storage identifier in a separate custody record.
- `tracecase/examine.py` checks ten header families and searches with a 1 MiB read window.
  Suffix warnings are heuristics. Unknown headers remain undetermined. Archives are not decompressed.
- Carving starts at nonzero PNG signatures and checks chunk lengths, CRCs and selected ordering rules.
  The first 128 candidates per file are examined, with 16 MiB and 8,192 chunks per candidate.
  The program records rejections and skipped counts. It does not decode pixels, prove that an image
  was deleted, or reconstruct fragmented content. A PNG starting at byte zero gets a header classification.
- This is a logical collector for static laboratory inputs. It skips links, reparse points and
  special files. It cannot capture unallocated disk space, file permissions, alternate streams,
  live memory or filesystem journals. It does not defend against concurrent hostile path swaps.
  An event log cannot establish a complete legal chain of custody.

## Reproduce the evaluation

```sh
python -m unittest discover -s tests -v
python benchmark.py
```

The test module covers streaming search, malformed data, preservation controls and an end-to-end case.
The benchmark creates disposable data under the current directory. Allow at least 300 MiB of free space.
It runs one warm-up and five timed repetitions for each workload and prints JSON. The scan
includes acquisition, copy checking, examination, reporting and final checks. The separate verify
timer measures a second audit with the external digest. Input generation and cleanup are excluded.
See `results/tests.txt` and `results/benchmark.json` for the reference run.
Operating system caches are not cleared. Results vary with hardware, storage and background activity.

## Background

- [NIST SP 800-86, sections 3 and 4](https://csrc.nist.gov/pubs/sp/800/86/final)
- [W3C PNG Third Edition, sections 5 and 11](https://www.w3.org/TR/png-3/)
- [Lyle and Ayers, testing graphic file carving tools](https://www.nist.gov/publications/strategy-testing-graphic-file-carving-tools)
