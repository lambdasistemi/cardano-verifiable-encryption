"""Reads the walkthrough page: the programs it lists and the commands it runs.

    walkthrough.py programs PAGE            the programs the page uses beyond the archive, one a line
    walkthrough.py extract PAGE DIRECTORY   the page's commands, one file for each block

The programs are the bulleted names under the heading "Programs beyond the archive", at any level. A command block
is a fenced block of the language sh. Its first line is a comment that titles it, and the start of
that title says what the block needs: "Downloads the release." fetches the archive and its checksum
file, "Needs the network." talks to a public service, and any other title works offline. Each block
is written to DIRECTORY as NN.sh, in the order of the page, and DIRECTORY/index.tsv lists
number, kind and title, one block a line. The page is the one source: the runner executes what this
writes, so no second copy of a command exists."""
import re
import sys
from pathlib import Path

HEADING = "Programs beyond the archive"
KINDS = (("Downloads the release.", "download"), ("Needs the network.", "network"))


def listed_programs(text):
    names, inside = [], False
    for line in text.splitlines():
        if line.startswith("#"):
            inside = line.lstrip("#").strip() == HEADING
        elif inside and (match := re.match(r"^- `([^`\s]+)`", line)):
            names.append(match.group(1))
    return names


def blocks(text):
    found = []
    for match in re.finditer(r"^```sh\n(.*?)^```$", text, re.M | re.S):
        lines = match.group(1).splitlines()
        if not lines or not lines[0].startswith("# "):
            sys.exit(f"walkthrough.py: a command block starts without a title comment: {match.group(1)[:60]!r}")
        title = lines[0][2:].strip()
        kind = next((kind for prefix, kind in KINDS if title.startswith(prefix)), "offline")
        found.append((kind, title, lines))
    return found


def main(arguments):
    if len(arguments) == 2 and arguments[0] == "programs":
        names = listed_programs(Path(arguments[1]).read_text())
        if not names:
            sys.exit(f"walkthrough.py: the page lists no programs under '{HEADING}'")
        print("\n".join(sorted(set(names))))
    elif len(arguments) == 3 and arguments[0] == "extract":
        text = Path(arguments[1]).read_text()
        found = blocks(text)
        if not listed_programs(text):
            sys.exit(f"walkthrough.py: the page lists no programs under '{HEADING}'")
        if sum(kind == "download" for kind, _, _ in found) > 1:
            sys.exit("walkthrough.py: more than one block downloads the release")
        directory = Path(arguments[2])
        directory.mkdir(parents=True)
        index = []
        for number, (kind, title, lines) in enumerate(found, start=1):
            (directory / f"{number:02d}.sh").write_text("\n".join(lines) + "\n")
            index.append(f"{number:02d}\t{kind}\t{title}")
        (directory / "index.tsv").write_text("\n".join(index) + "\n")
    else:
        sys.exit(__doc__)


main(sys.argv[1:])
