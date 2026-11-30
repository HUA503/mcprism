#!/usr/bin/env python3
"""Refresh release pins and displayed versions in maintained install docs."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)\Z")


def replace_one(path: Path, pattern: str, replacement: str) -> str:
    content = path.read_text(encoding="utf-8")
    updated, count = re.subn(pattern, replacement, content, count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"expected one version pin in {path.relative_to(ROOT)}, found {count}")
    return updated


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: update-version-pins.py vMAJOR.MINOR.PATCH YYYY-MM-DD")

    tag, release_date = sys.argv[1:]
    match = TAG_RE.fullmatch(tag)
    if match is None:
        raise SystemExit(f"invalid stable release tag: {tag}")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", release_date) is None:
        raise SystemExit(f"invalid release date: {release_date}")
    version = ".".join(match.groups())

    changed: list[Path] = []

    flake = ROOT / "flake.nix"
    content = replace_one(
        flake,
        r'^([ \t]*version[ \t]*=[ \t]*")[^"]+(";[ \t]*)$',
        rf"\g<1>{version}\g<2>",
    )
    flake.write_text(content, encoding="utf-8", newline="")
    changed.append(flake)

    gitlab = ROOT / "examples" / "gitlab-ci.yml"
    content = replace_one(
        gitlab,
        r'^([ \t]*MC_PRISM_VERSION:\s*")[^"]+("\s*(?:#.*)?)$',
        rf"\g<1>{tag}\g<2>",
    )
    gitlab.write_text(content, encoding="utf-8", newline="")
    changed.append(gitlab)

    readmes = [ROOT / "README.md", ROOT / "README.zh-CN.md"]
    readmes.extend(sorted((ROOT / "docs" / "i18n").glob("README.*.md")))
    for path in readmes:
        content = path.read_text(encoding="utf-8")
        updated = re.sub(r"\bv\d+\.\d+\.\d+\b", tag, content)
        updated = re.sub(
            r"(◆ mcprism\s+)v\d+\.\d+\.\d+(\s+·\s+)\d{4}-\d{2}-\d{2}",
            rf"\g<1>{tag}\g<2>{release_date}",
            updated,
        )
        if updated != content:
            path.write_text(updated, encoding="utf-8", newline="")
            changed.append(path)

    launch_kit = ROOT / "docs" / "LAUNCH-KIT.md"
    content = replace_one(
        launch_kit,
        r'^(\*\*Current release: \[)v\d+\.\d+\.\d+(\]\(https://github\.com/HUA503/mcprism/releases/tag/)v\d+\.\d+\.\d+(\)\.\*\*)$',
        rf"\g<1>{tag}\g<2>{tag}\g<3>",
    )
    launch_kit.write_text(content, encoding="utf-8", newline="")
    changed.append(launch_kit)

    print("Updated release pins:")
    for path in changed:
        print(f"- {path.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
