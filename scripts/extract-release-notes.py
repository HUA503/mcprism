#!/usr/bin/env python3
"""Extract one version's release notes from CHANGELOG.md."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


HEADING = re.compile(r"^## \[(?P<version>[^\]]+)\](?:\s+-.*)?\s*$")


def extract_notes(changelog: str, version: str) -> str:
    lines = changelog.splitlines()
    matches = [
        index
        for index, line in enumerate(lines)
        if (match := HEADING.match(line)) and match.group("version") == version
    ]
    if len(matches) != 1:
        raise ValueError(
            f"expected one changelog section for version {version}, found {len(matches)}"
        )

    start = matches[0] + 1
    end = next(
        (index for index in range(start, len(lines)) if lines[index].startswith("## ")),
        len(lines),
    )
    notes = "\n".join(lines[start:end]).strip()
    if not notes:
        raise ValueError(f"changelog section for version {version} is empty")
    return notes + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release version without the leading v")
    parser.add_argument("output", type=Path, help="path to write the Markdown notes")
    args = parser.parse_args()

    try:
        notes = extract_notes(Path("CHANGELOG.md").read_text(encoding="utf-8"), args.version)
        args.output.write_text(notes, encoding="utf-8", newline="\n")
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
