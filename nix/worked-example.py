"""The mints a documentation page shows are the mints Lean prints.

Usage: worked-example.py LEAN_CHECK_OUTPUT PAGE [PAGE ...]
       worked-example.py --self-test

LEAN_CHECK_OUTPUT is what the `lean` check printed. After its verdict on the
axioms it prints every mint of the worked example, one line for each
(`lean/CheckpointMints.lean`). Every line after the verdict is read: there must
be at least one, and each must be a mint.

Each PAGE must hold exactly one table with the seven columns below, and that
table must have exactly one row for each printed mint, found by its checkpoint
identity and position, with every other column equal to what Lean printed. A
missing row, a row for a mint Lean did not print, two rows for one mint and a
differing value are each refused.

The self-test hands the same comparison a correct page and then broken ones,
and requires a refusal for each broken one.
"""
import re
import sys
from pathlib import Path

VERDICT = re.compile(r"^\d+ theorems, standard axioms only$")
MINT = re.compile(
    r"^checkpoint identity (?P<identity>\d+), position (?P<position>\d+), "
    r"public key (?P<key>\d+), path (?P<path>\[[^\]]*\]), name (?P<name>\(.*\)), "
    r"recovered (?P<recovered>\[[^\]]*\]), plaintext hash (?P<hash>\d+)$"
)
SEPARATOR = re.compile(r"^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?$")
COLUMNS = {
    "checkpoint identity": "identity",
    "position": "position",
    "public key": "key",
    "path": "path",
    "name": "name",
    "recovered": "recovered",
    "plaintext hash": "hash",
}
TITLES = {field: title for title, field in COLUMNS.items()}


class Refused(Exception):
    pass


def squeeze(value):
    """Drop the spaces around commas and brackets, and no others: `10 00` is not `1000`."""
    return re.sub(r"\s*([,\[\]()])\s*", r"\1", value.strip())


def called(mint):
    return f"checkpoint identity {mint['identity']}, position {mint['position']}"


def printed_mints(output):
    """Every mint Lean printed, in order: every line after the verdict."""
    lines = output.splitlines()
    verdicts = [i for i, line in enumerate(lines) if VERDICT.match(line)]
    if not verdicts:
        raise Refused("the Lean output has no verdict on the axioms, so nothing follows it")
    after = lines[verdicts[-1] + 1 :]
    if not after:
        raise Refused("Lean printed no mint after its verdict")
    mints = []
    for line in after:
        found = MINT.match(line)
        if not found:
            raise Refused(f"a line after the verdict is not a mint: {line!r}")
        mint = {field: squeeze(value) for field, value in found.groupdict().items()}
        if any(called(mint) == called(other) for other in mints):
            raise Refused(f"Lean printed two mints for {called(mint)}")
        mints.append(mint)
    return mints


def cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def mint_tables(page):
    """The rows of every table of the page that has all seven columns."""
    tables, block, fenced = [], [], False
    for line in page.splitlines() + [""]:
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced and line.lstrip().startswith("|"):
            block.append(line)
            continue
        if len(block) >= 2:
            header = [cell.lower() for cell in cells(block[0])]
            if all(title in header for title in COLUMNS):
                if not SEPARATOR.match(block[1].strip()):
                    raise Refused(f"the table of mints has no separator row under its header: {block[1]}")
                rows = []
                for line_of_row in block[2:]:
                    values = cells(line_of_row)
                    if len(values) != len(header):
                        raise Refused(f"a row has {len(values)} cells under {len(header)} columns: {line_of_row}")
                    rows.append(
                        {COLUMNS[title]: squeeze(value.replace("`", ""))
                         for title, value in zip(header, values) if title in COLUMNS}
                    )
                tables.append(rows)
        block = []
    return tables


def compare(mints, page):
    """The problems of one page, as sentences. No problem: an empty list."""
    tables = mint_tables(page)
    if len(tables) != 1:
        return [f"expected one table of mints, found {len(tables)}"]
    rows, problems = tables[0], []
    for mint in mints:
        matching = [row for row in rows if called(row) == called(mint)]
        if not matching:
            problems.append(f"missing row: no row for the mint of {called(mint)}")
        elif len(matching) > 1:
            problems.append(f"duplicate rows: {len(matching)} rows for the mint of {called(mint)}")
        else:
            for field, title in TITLES.items():
                if matching[0][field] != mint[field]:
                    problems.append(
                        f"mismatch for the mint of {called(mint)}: {title}: "
                        f"the page has {matching[0][field]}, Lean printed {mint[field]}"
                    )
    for row in rows:
        if not any(called(row) == called(mint) for mint in mints):
            problems.append(f"extra row: Lean printed no mint for {called(row)}")
    return problems


def self_test():
    line = ("checkpoint identity {0}, position {1}, public key {2}, path [3, {2}], "
            "name ({0}, {1}, 5, [6, 7], 8{1}), recovered [9, 1{1}], plaintext hash 8{1}")
    first, second = line.format(1, 0, 11), line.format(1, 1, 12)
    output = "2 theorems, standard axioms only\n" + first + "\n" + second + "\n"
    title = "| Checkpoint identity | Position | Public key | Path | Name | Recovered | Plaintext hash |\n"
    head = title + "|---|---|---|---|---|---|---|\n"
    row = "| `{0}` | `{1}` | `{2}` | `[3, {2}]` | `({0}, {1}, 5, [6, 7], 8{1})` | `[9, 1{1}]` | `8{1}` |\n"
    one, two = row.format(1, 0, 11), row.format(1, 1, 12)
    good = "Text.\n\n" + head + one + two + "\nMore text.\n"
    if compare(printed_mints(output), good):
        raise Refused("self-test: the correct page was refused")
    swapped = one.replace("| `1` | `0` |", "| `1` | `1` |") + two.replace("| `1` | `1` |", "| `1` | `0` |")
    wrong = "mismatch for the mint of checkpoint identity 1, position "
    broken_pages = {
        "missing row": head + one,
        "extra row": head + one + two + row.format(1, 2, 13),
        "duplicate rows": head + one + two + two,
        wrong + "0: public key": head + row.format(1, 0, 99).replace("[3, 99]", "[3, 11]") + two,
        wrong + "0: name": head + swapped,
        wrong + "0: path": head + one.replace("[3, 11]", "[3, 12]") + two,
        wrong + "1: recovered": head + one + two.replace("[9, 11]", "[9, 12]"),
        wrong + "1: plaintext hash": head + one + two.replace("| `81` |", "| `80` |"),
        wrong + "1: public key: the page has 1 2": head + one + two.replace("| `12` |", "| `1 2` |"),
        "expected one table of mints, found 0": "No table here.\n",
        "expected one table of mints, found 2": good + "\n" + good,
    }
    for wanted, page in broken_pages.items():
        problems = compare(printed_mints(output), page)
        if not any(problem.startswith(wanted) for problem in problems):
            raise Refused(f"self-test: wanted a refusal starting {wanted!r}, got {problems}")
    refused_pages = {
        "a row has 8 cells under 7 columns": head + one + two.rstrip("\n") + " extra |\n",
        "the table of mints has no separator row": title + one + two,
    }
    for wanted, page in refused_pages.items():
        try:
            compare(printed_mints(output), page)
        except Refused as refusal:
            if str(refusal).startswith(wanted):
                continue
        raise Refused(f"self-test: wanted a refusal starting {wanted!r}")
    broken_outputs = {
        "the Lean output has no verdict": first + "\n",
        "Lean printed no mint": "2 theorems, standard axioms only\n",
        "a line after the verdict is not a mint": output + "something else\n",
        "Lean printed two mints": output + first + "\n",
    }
    for wanted, text in broken_outputs.items():
        try:
            printed_mints(text)
        except Refused as refusal:
            if str(refusal).startswith(wanted):
                continue
        raise Refused(f"self-test: wanted a refusal starting {wanted!r}")
    cases = len(broken_pages) + len(refused_pages) + len(broken_outputs)
    print(f"self-test: {cases} cases, every broken page and output refused")


def main(arguments):
    sys.stdout.reconfigure(line_buffering=True)
    if arguments == ["--self-test"]:
        self_test()
        return
    if len(arguments) < 2:
        sys.exit(__doc__)
    mints = printed_mints(Path(arguments[0]).read_text())
    print(f"Lean printed {len(mints)} mints:")
    for mint in mints:
        print(f"  {called(mint)}")
    failed = False
    for name in arguments[1:]:
        problems = compare(mints, Path(name).read_text())
        if problems:
            failed = True
            for problem in problems:
                print(f"{name}: {problem}", file=sys.stderr)
        else:
            print(f"{name}: one row for each of the {len(mints)} mints, every value as printed")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as refusal:
        print(refusal, file=sys.stderr)
        sys.exit(1)
