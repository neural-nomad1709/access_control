"""What this repository publishes: example addresses only, nothing that
``.gitignore`` keeps private, and documents whose links all work.

``.gitignore`` does not affect a file that is already tracked, so a private file
can stay published after a rule for it is added. These tests read git's own list.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]

#: Loopback, "any", and the ranges RFC 5737 reserves for documentation.
EXAMPLE_NETWORKS = [
    ipaddress.ip_network(network)
    for network in (
        "127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    )
]
ADDRESS = re.compile(r"(?<![\w.~])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)")
LINK = re.compile(r"\]\(([^)\s]+)\)")


def _git(*arguments: str) -> list[str]:
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(
        ["git", *arguments], cwd=ROOT, capture_output=True, text=True, check=True
    )
    return listed.stdout.splitlines()


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _anchors(markdown: str) -> set[str]:
    """The anchor GitHub gives each heading, numbered when a heading repeats."""
    seen: dict[str, int] = {}
    anchors = set()
    without_code = re.sub(r"^```.*?^```", "", markdown, flags=re.S | re.M)
    for heading in re.findall(r"^#{1,6} +(.+?) *$", without_code, flags=re.M):
        shown = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading).lower()
        slug = re.sub(r"[^\w\- ]", "", shown).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(f"{slug}-{count}" if count else slug)
    return anchors


def test_no_tracked_file_is_one_the_ignore_rules_keep_private() -> None:
    assert _git("ls-files", "--cached", "--ignored", "--exclude-standard") == []


def test_every_address_is_an_example_address() -> None:
    real = []
    for name in _git("ls-files", ":!uv.lock"):
        for number, line in enumerate(_text(name).splitlines(), 1):
            for found in ADDRESS.findall(line):
                try:
                    address = ipaddress.ip_address(found)
                except ValueError:
                    continue
                if not any(address in network for network in EXAMPLE_NETWORKS):
                    real.append(f"{name}:{number}: {found}")
    assert real == []


def test_every_document_link_leads_somewhere() -> None:
    broken = []
    for name in _git("ls-files", "*.md"):
        for target in LINK.findall(_text(name)):
            if re.match(r"[a-z]+:", target):
                continue
            path, _, anchor = target.partition("#")
            linked = (ROOT / name).parent / path if path else ROOT / name
            if not linked.exists():
                broken.append(f"{name}: {target}")
            elif anchor and anchor not in _anchors(linked.read_text(encoding="utf-8")):
                broken.append(f"{name}: {target} (no such heading)")
    assert broken == []
