"""Compares the example's output with what Lean evaluates, value by value.

Each file holds one `label: value` line per value. Usage: compare-example.py EXPECTED ACTUAL,
where EXPECTED is what Lean printed. Exits 0 when every value of each side is on the other and
equal; otherwise names the first differing value, with both sides, and exits 1. A value missing
from either side is a difference."""
import sys
from pathlib import Path


def read(path):
    values = []
    for number, line in enumerate(Path(path).read_text().splitlines(), start=1):
        label, separator, value = line.partition(": ")
        if not separator or not label:
            sys.exit(f"{path} line {number} is not 'label: value': {line!r}")
        if any(label == seen for seen, _ in values):
            sys.exit(f"{path} line {number} repeats the label {label!r}")
        values.append((label, value))
    return values


def differences(expected, actual):
    found = []
    actual_by_label = dict(actual)
    expected_labels = {label for label, _ in expected}
    for label, value in expected:
        if label not in actual_by_label:
            found.append(f"{label}: Lean says {value}, the program prints nothing")
        elif actual_by_label[label] != value:
            found.append(f"{label}: Lean says {value}, the program says {actual_by_label[label]}")
    for label, value in actual:
        if label not in expected_labels:
            found.append(f"{label}: Lean prints nothing, the program says {value}")
    return found


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: compare-example.py EXPECTED ACTUAL")
    expected, actual = read(sys.argv[1]), read(sys.argv[2])
    if not expected:
        sys.exit("Lean printed no values")
    found = differences(expected, actual)
    if found:
        print(f"first difference, {found[0]}", file=sys.stderr)
        print(f"{len(found)} value(s) differ of {len(expected)} expected", file=sys.stderr)
        sys.exit(1)
    print(f"{len(expected)} values equal what Lean evaluates")


main()
