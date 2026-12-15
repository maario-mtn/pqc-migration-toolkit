"""Measure the precision and recall of the code scanner on the labelled fixtures."""

import re
from pathlib import Path

from pqc_toolkit.code_scanner import find_python_files, scan_source

FIXTURES = Path(__file__).parent / "fixtures"
LABEL = re.compile(r"# expect: (\S+) (\S+)")

expected = set()
found = set()

for file in find_python_files(FIXTURES):
    source = file.read_text(encoding="utf-8")
    for number, line in enumerate(source.splitlines(), start=1):
        if label := LABEL.search(line):
            expected.add((file.name, number, label[1], label[2]))
    for finding in scan_source(source, file.name):
        found.add((file.name, finding.location.line, finding.algorithm, str(finding.usage)))

correct = expected & found

for name, line, algorithm, usage in sorted(found - expected):
    print(f"False positive: {name}:{line} {algorithm} {usage}")
for name, line, algorithm, usage in sorted(expected - found):
    print(f"False negative: {name}:{line} {algorithm} {usage}")

print(f"Precision: {len(correct)}/{len(found)} = {len(correct) / len(found):.0%}")
print(f"Recall:    {len(correct)}/{len(expected)} = {len(correct) / len(expected):.0%}")
