#!/usr/bin/env python3
"""Fails when a docs link is broken, a feature is missing from STATUS.md, a page cannot be reached
from AGENTS.md, a page names a file that does not exist, STRUCTURE.md leaves out a file of the code,
a plan or decision is missing from the map in AGENTS.md, or the version numbers differ."""
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
SKIP = {"target", "node_modules", ".git"}
VERSIONS = {
    "Cargo.toml": r'^version = "(.*)"$',
    "app/src-tauri/Cargo.toml": r'^version = "(.*)"$',
    "app/src-tauri/tauri.conf.json": r'"version": "(.*)"',
    "app/package.json": r'"version": "(.*)"',
}
# Files that belong in STRUCTURE.md. Every crate has the ordinary ones, so those are left out.
OWNED = ["crates/*/src/*.rs", "app/src-tauri/src/*.rs", "scripts/*.*", "scripts/release/*", ".github/workflows/*"]
ORDINARY = {"lib.rs", "main.rs"}
NAMED = re.compile(r"`([\w./-]+\.(?:rs|sh|py|yml|tsx?|css|ps1|swift|toml|yar|pub|url))`")
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def links(page):
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
    for target in LINK.findall(re.sub(r"`[^`\n]*`", "", text)):
        if not re.match(r"[a-z]+:|#", target):
            yield target, (page.parent / unquote(target.split("#")[0])).resolve()


def main():
    problems = []
    pages = [p for p in ROOT.rglob("*.md") if not SKIP & set(p.relative_to(ROOT).parts)]
    for page in pages:
        for target, path in links(page):
            if not path.exists():
                problems.append(f"{page.relative_to(ROOT)}: broken link {target}")
    status = {path for _, path in links(ROOT / "docs/STATUS.md")}
    for feature in (ROOT / "docs/features").glob("*.md"):
        if feature.resolve() not in status:
            problems.append(f"docs/STATUS.md: does not link {feature.name}")
    reached, queue = set(), [(ROOT / "AGENTS.md").resolve()]
    while queue:
        page = queue.pop()
        if page in reached or page.suffix != ".md" or not page.exists():
            continue
        reached.add(page)
        queue += [path for _, path in links(page)]
    for page in pages:
        if "docs" in page.relative_to(ROOT).parts and page.resolve() not in reached:
            problems.append(f"{page.relative_to(ROOT)}: cannot be reached from AGENTS.md")
    # Plans and the design record what was intended on their day, so they may name files that are gone.
    files = {p.name for p in ROOT.rglob("*") if p.is_file() and not SKIP & set(p.relative_to(ROOT).parts)}
    for page in pages:
        if "superpowers" not in page.parts:
            for name in NAMED.findall(page.read_text(encoding="utf-8")):
                if Path(name).name not in files:
                    problems.append(f"{page.relative_to(ROOT)}: names {name}, which does not exist")
    structure = (ROOT / "docs/STRUCTURE.md").read_text(encoding="utf-8")
    for file in sorted({p for pattern in OWNED for p in ROOT.glob(pattern)}):
        if file.name not in ORDINARY and f"{file.name}`" not in structure:
            problems.append(f"docs/STRUCTURE.md: leaves out {file.relative_to(ROOT)}")
    mapped = {path for _, path in links(ROOT / "AGENTS.md")}
    for folder in ("docs/decisions", "docs/superpowers"):
        for page in sorted((ROOT / folder).rglob("*.md")):
            if page.resolve() not in mapped:
                problems.append(f"AGENTS.md: does not link {page.relative_to(ROOT)}")
    versions = {}
    for file, pattern in VERSIONS.items():
        if (ROOT / file).exists():
            found = re.search(pattern, (ROOT / file).read_text(encoding="utf-8"), re.M)
            versions[file] = found and found[1]
    if len(set(versions.values())) > 1:
        problems.append(f"different versions: {versions}")
    print("\n".join(problems) or f"Docs are consistent ({len(pages)} pages).")
    return bool(problems)


sys.exit(main())
