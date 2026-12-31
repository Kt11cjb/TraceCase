"""Repeatable end-to-end benchmark. Prints raw trials and summary as JSON."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import json
import platform
import random
import statistics
from tracecase.case import scan, verify
from tracecase.examine import BLOCK, PNG

WORKLOADS = [(1, 32), (32, 32), (512, 32), (4, 128)]
TRIALS = 5
NEEDLE = b"ORCHID-TRACE-17"


def generate(source, count, mib):
    # Every case has one hit, at the very end. Every file has a distinct binary ID.
    rng = random.Random(2025)
    block = rng.randbytes(BLOCK)
    if NEEDLE in block * 2 or PNG in block * 2:
        raise ValueError("Unexpected marker in benchmark setup")
    length = mib * BLOCK // count
    for i in range(count):
        with (source / f"item{i:04d}.raw").open("wb") as f:
            for offset in range(0, length, BLOCK):
                f.write(block[:min(length - offset, BLOCK)])
            f.seek(0)
            f.write(i.to_bytes(8, "big"))
            if i == count - 1:
                f.seek(-len(NEEDLE), 2)
                f.write(NEEDLE)


def trial(source, case, count, mib):
    t0 = perf_counter_ns()
    data, ref = scan(source, case, [NEEDLE.decode()], "PERF", "Lab")
    t1 = perf_counter_ns()
    errors = verify(case, ref)
    t2 = perf_counter_ns()
    items = data["entries"]
    offsets = [(i["path"], h["offsets"], h["count"]) for i in items for h in i["hits"]]
    expected = [(f"item{count-1:04d}.raw", [mib * BLOCK // count - len(NEEDLE)], 1)]
    if (errors or data["total_bytes"] != mib * BLOCK or len(items) != count or
            offsets != expected or data["duplicate_groups"] or any(i["recovered"] for i in items)):
        raise RuntimeError("Invalid trial")
    return dict(scan_ms=(t1-t0)/1e6, verify_ms=(t2-t1)/1e6)


def main():
    results = []
    for count, mib in WORKLOADS:
        with TemporaryDirectory(dir=".") as folder:
            source = Path(folder) / "source"
            source.mkdir()
            generate(source, count, mib)
            times = []
            for n in range(TRIALS + 1):
                with TemporaryDirectory(dir=folder) as out:
                    result = trial(source, Path(out)/"case", count, mib)
                    if n:
                        times.append(result)
            median = statistics.median(row["scan_ms"] for row in times)
            results.append(dict(files=count, mib=mib, runs=times, median_ms=median,
                mib_per_second=mib * 1000 / median,
                median_verify_ms=statistics.median(row["verify_ms"] for row in times)))
    print(json.dumps(dict(python=platform.python_version(), os=platform.system(),
                          os_version=platform.version(), block_bytes=BLOCK,
                          warmups=1, repeats=TRIALS, workloads=results), indent=2))


if __name__ == "__main__":
    main()
