#!/usr/bin/env python3
"""Refresh release pins and displayed versions in maintained install docs."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)\Z")


def read_text_preserving_newlines(path: Path) -> str:
    with path.open("r", encoding="utf-8", newline="") as file:
        return file.read()


def write_text_preserving_newlines(path: Path, content: str) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        file.write(content)


def replace_one(path: Path, pattern: str, replacement: str) -> str:
    content = read_text_preserving_newlines(path)
    return replace_one_in_text(path, content, pattern, replacement)


def replace_one_in_text(
    path: Path, content: str, pattern: str, replacement: str
) -> str:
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
        r'^([ \t]*version[ \t]*=[ \t]*")[^"]+(";[ \t]*)(\r?)$',
        rf"\g<1>{version}\g<2>\g<3>",
    )
    write_text_preserving_newlines(flake, content)
    changed.append(flake)

    gitlab = ROOT / "examples" / "gitlab-ci.yml"
    content = replace_one(
        gitlab,
        r'^([ \t]*MC_PRISM_VERSION:\s*")[^"]+("\s*(?:#.*)?)(\r?)$',
        rf"\g<1>{tag}\g<2>\g<3>",
    )
    write_text_preserving_newlines(gitlab, content)
    changed.append(gitlab)

    version_docs = [
        ROOT / ".pre-commit-hooks.yaml",
        ROOT / "README.md",
        ROOT / "README.zh-CN.md",
        ROOT / "docs" / "GITHUB-ACTION-MARKETPLACE.md",
    ]
    version_docs.extend(sorted((ROOT / "docs" / "i18n").glob("README.*.md")))
    # Keep release pins in the pre-commit hook, READMEs, and website aligned.
    version_docs.extend(sorted((ROOT / "site").rglob("*.html")))
    for path in version_docs:
        content = read_text_preserving_newlines(path)
        # Update only mcprism pins. A global semver replacement also changes
        # unrelated examples (for example actions/checkout version comments)
        # and historical release notes.
        updated = re.sub(
            r"(MC_PRISM_VERSION\s*=\s*)([\"']?)v\d+\.\d+\.\d+([\"']?)",
            rf"\g<1>\g<2>{tag}\g<3>",
            content,
        )
        updated = re.sub(
            r'("MC_PRISM_VERSION"\s*:\s*")v\d+\.\d+\.\d+\b',
            rf"\g<1>{tag}",
            updated,
        )
        updated = re.sub(r"(\brev:\s*)v\d+\.\d+\.\d+\b", rf"\g<1>{tag}", updated)
        updated = re.sub(
            r"(uses:\s*HUA503/mcprism@)v\d+\.\d+\.\d+\b",
            rf"\g<1>{tag}",
            updated,
        )
        updated = re.sub(
            r"(assets/demo\.gif\?v=)\d+\.\d+\.\d+\b",
            rf"\g<1>{version}",
            updated,
        )
        updated = re.sub(
            r"(◆ mcprism\s+)v\d+\.\d+\.\d+(\s+·\s+)\d{4}-\d{2}-\d{2}",
            rf"\g<1>{tag}\g<2>{release_date}",
            updated,
        )
        if updated != content:
            write_text_preserving_newlines(path, updated)
            changed.append(path)

    marketplace_doc = ROOT / "docs" / "GITHUB-ACTION-MARKETPLACE.md"
    content = replace_one(
        marketplace_doc,
        r'^(\*\*Release title:\*\* mcprism )v\d+\.\d+\.\d+(\r?)$',
        rf"\g<1>{tag}\g<2>",
    )
    write_text_preserving_newlines(marketplace_doc, content)
    if marketplace_doc not in changed:
        changed.append(marketplace_doc)

    launch_kit = ROOT / "docs" / "LAUNCH-KIT.md"
    content = replace_one(
        launch_kit,
        r'^(\*\*Current release: \[)v\d+\.\d+\.\d+(\]\(https://github\.com/HUA503/mcprism/releases/tag/)v\d+\.\d+\.\d+(\)\.\*\*)(\r?)$',
        rf"\g<1>{tag}\g<2>{tag}\g<3>\g<4>",
    )
    write_text_preserving_newlines(launch_kit, content)
    changed.append(launch_kit)

    print("Updated release pins:")
    for path in changed:
        print(f"- {path.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
