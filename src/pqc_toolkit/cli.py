"""Command-line interface."""

import argparse
import sys
from pathlib import Path

from pqc_toolkit.code_scanner import find_python_files, scan_source
from pqc_toolkit.models import Finding, Priority


def print_table(findings: list[Finding]) -> None:
    """Print the findings, the most urgent first."""
    order = list(Priority)
    findings = sorted(findings, key=lambda f: order.index(f.assessment.priority))

    print(f"{'PRIORITY':<10}{'ALGORITHM':<11}{'USAGE':<19}LOCATION")
    for finding in findings:
        priority = finding.assessment.priority
        print(f"{priority:<10}{finding.algorithm:<11}{finding.usage:<19}{finding.location}")


def scan(root: Path) -> None:
    """Scan a file or folder and print the result."""
    files = find_python_files(root)
    findings = []
    skipped = 0

    for file in files:
        try:
            findings.extend(scan_source(file.read_bytes(), str(file)))
        except (OSError, SyntaxError, ValueError) as error:
            skipped += 1
            print(f"Skipped {file}: {error}", file=sys.stderr)

    if findings:
        print_table(findings)
        print()
    print(f"{len(findings)} findings, {len(files) - skipped} files scanned, {skipped} skipped")


def main() -> None:
    parser = argparse.ArgumentParser(prog="pqc-toolkit")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="find vulnerable cryptography in Python code")
    scan_parser.add_argument("path", type=Path, help="file or folder to scan")
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"path does not exist: {args.path}")
    scan(args.path)


if __name__ == "__main__":
    main()
