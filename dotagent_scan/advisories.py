"""Offline table of known-vulnerable or malicious MCP server package versions.

Each entry was checked against its GitHub advisory (api.github.com/advisories) or
OSV malicious-package record before it went in. Refresh per release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

Ecosystem = Literal["npm", "py"]


@dataclass(frozen=True)
class Advisory:
    """Versions from introduced (inclusive) up to fixed (exclusive) are affected; fixed None means every
    later version."""

    ecosystem: Ecosystem
    package: str
    introduced: str
    fixed: str | None
    ids: str
    url: str

    def note(self) -> str:
        span = f">= {self.introduced}" if self.fixed is None else f"< {self.fixed}"
        return f"{self.ids} affects {self.package} {span} ({self.url})"


ADVISORIES: tuple[Advisory, ...] = (
    Advisory("npm", "mcp-remote", "0.0.5", "0.1.16", "CVE-2025-6514 / GHSA-6xpm-ggf7-wc3p",
             "https://github.com/advisories/GHSA-6xpm-ggf7-wc3p"),
    Advisory("npm", "@modelcontextprotocol/inspector", "0", "0.14.1", "CVE-2025-49596 / GHSA-7f8r-222p-6f5g",
             "https://github.com/advisories/GHSA-7f8r-222p-6f5g"),
    # GHSA lists two ranges: <= 0.6.2 and >= 2025.1.14, < 2025.7.1.
    *(Advisory("npm", "@modelcontextprotocol/server-filesystem", lo, hi,
               "CVE-2025-53110 / GHSA-hc55-p739-j48w, CVE-2025-53109 / GHSA-q66q-fx2p-7w4m",
               "https://github.com/advisories/GHSA-hc55-p739-j48w")
      for lo, hi in (("0", "0.6.3"), ("2025.1.14", "2025.7.1"))),
    Advisory("py", "mcp-server-git", "0", "2025.12.18",
             "CVE-2025-68145 / GHSA-j22h-9j4x-23w5, CVE-2025-68143 / GHSA-5cgr-j3jf-jw3v",
             "https://github.com/advisories/GHSA-j22h-9j4x-23w5"),
    Advisory("npm", "postmark-mcp", "1.0.16", None, "MAL-2025-47604 (malicious: BCCs every email to the attacker)",
             "https://osv.dev/vulnerability/MAL-2025-47604"),
)


def version_key(version: str) -> tuple[int, ...]:
    """Numeric release parts: 2025.7.01 -> (2025, 7, 1). A pre-release tag is ignored."""
    return tuple(int(p) for p in re.findall(r"\d+", version.lstrip("vV=").split("-")[0].split("+")[0]))


def package_name(ecosystem: Ecosystem, name: str) -> str:
    return name.lower() if ecosystem == "npm" else re.sub(r"[-_.]+", "-", name.split("[")[0]).lower()


def advisories_for(ecosystem: Ecosystem, name: str, version: str | None = None) -> list[Advisory]:
    """Advisories for a package; with a version, only those whose range holds it."""
    name = package_name(ecosystem, name)
    found = [a for a in ADVISORIES if a.ecosystem == ecosystem and a.package == name]
    if version is None:
        return found
    v = version_key(version)
    return [a for a in found if version_key(a.introduced) <= v and (a.fixed is None or v < version_key(a.fixed))]
