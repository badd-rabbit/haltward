#!/usr/bin/env python3
"""Fails when a docs link is broken, a feature is missing from STATUS.md,
a page cannot be reached from AGENTS.md, or the version numbers differ."""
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
