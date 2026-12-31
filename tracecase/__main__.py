"""Run with python -m tracecase."""
import argparse
from pathlib import Path
import sys
from . import __version__
from .case import scan, verify
from .demo import create_demo


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tracecase", description="Offline logical file forensics")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="Generate and analyze a synthetic exercise")
    demo.add_argument("folder", type=Path, help="New directory")
    job = commands.add_parser("scan", help="Copy and examine an authorized, stable directory")
    job.add_argument("source", type=Path)
    job.add_argument("output", type=Path, help="New directory outside the source")
    job.add_argument("--case-id", required=True)
    job.add_argument("--examiner", required=True)
    job.add_argument("-k", "--keyword", action="append", default=[], help="Exact UTF-8 term. Repeatable.")
    check = commands.add_parser("verify", help="Rehash a case and report unexpected or missing files")
    check.add_argument("folder", type=Path)
    check.add_argument("--anchor", help="Independently retained manifest SHA-256")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            errors = verify(args.folder, args.anchor)
            if errors:
                print("\n".join(errors), file=sys.stderr)
                return 1
            print("PASS | " + ("external digest and file checks match" if args.anchor
                               else "local consistency only. No external digest supplied."))
            return 0
        if args.command == "demo":
            args.folder.mkdir(parents=True, exist_ok=False)
            source = args.folder / "evidence"
            output = args.folder / "case"
            create_demo(source)
            data, anchor = scan(source, output, ["ORCHID"], "ORCHID-17", "Training Lab")
        else:
            output = args.output
            data, anchor = scan(args.source, output, args.keyword, args.case_id, args.examiner)
        print(f'{data["case_id"]} | {len(data["entries"])} files | {data["total_bytes"]:,} bytes'
              f' | {len(data["skipped"])} skipped')
        print("Review:", output / "review.html")
        print("Keep this manifest SHA-256 separately:", anchor)
        return 0
    except (OSError, ValueError, OverflowError) as exc:
        print(f"ERROR | {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
