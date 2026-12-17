"""Discovery and parsing: the only place that touches the filesystem.

Raw files become artifacts here. A file that cannot be read or parsed
becomes one INFO finding; nothing in this module raises on bad input.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePath
from typing import Callable, Iterable, Mapping

from .evidence import escape_invisible
from .model import AgentSettings, Artifact, Finding, Hook, McpServer, PackageScript, Severity, SkillScript, TextDoc

MAX_BYTES = 2_000_000
SKIP_DIRS = {"node_modules", ".git"}

MCP_FILE_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}
# The client that reads an MCP file by its name alone; mcp.json depends on its directory.
MCP_FILE_CLIENTS = {".mcp.json": "claude-code", "mcp_config.json": "windsurf", "claude_desktop_config.json": "claude-desktop"}
# The client that owns a dot directory, for files read by name in it (.windsurf/mcp.json). First match wins.
DIR_CLIENTS = {".cursor": "cursor", ".vscode": "vscode", ".windsurf": "windsurf", ".continue": "continue"}
MEMORY_FILE_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md"}
PLUGIN_CLIENTS = {".claude-plugin": "claude-code", ".cursor-plugin": "cursor", ".codex-plugin": "codex"}
RULE_FILE_NAMES = {".cursorrules", ".windsurfrules", ".clinerules"}
# Files the agent loads into every session, whatever the task.
ALWAYS_LOADED_NAMES = MEMORY_FILE_NAMES | RULE_FILE_NAMES | {"copilot-instructions.md"}
SCRIPT_SUFFIXES = {".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".ts"}
DOC_DIRS = {"agents": "agent", "commands": "command", "rules": "rule", ".clinerules": "rule", "skills": "skill",
            "memory": "memory"}
FRONTMATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---", re.S)
ALWAYS_APPLY = re.compile(r"^alwaysApply:\s*[\"']?true[\"']?\s*$", re.M | re.I)
APPLY_TO_ALL = re.compile(r"^applyTo:\s*[\"']?\*\*(?:/\*)?[\"']?\s*$", re.M)
# Cline loads every file in .clinerules/ unless its frontmatter scopes it with paths:.
CLINE_PATHS = re.compile(r"^paths:", re.M)
TRANSPORTS = {
    "stdio": "stdio",
    "local": "stdio",
    "http": "http",
    "streamable-http": "http",
    "streamable_http": "http",
    "streamablehttp": "http",
    "remote": "http",
    "sse": "sse",
}


@dataclass
class Discovery:
    artifacts: list[Artifact] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files: int = 0


# ---------------------------------------------------------------- JSON


def _strip_jsonc(text: str) -> str:
    """Drop // and /* */ comments and trailing commas outside strings.

    Two passes: a comma followed by a comment is only seen as trailing once
    the first pass has removed the comment.
    """
    return _strip_pass(_strip_pass(text))


def _strip_pass(text: str) -> str:
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif ch == ",":
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def load_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


# ---------------------------------------------------------------- parsers


def _strs(value) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in value.items()}


def _descriptions(node) -> Iterable[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "description" and isinstance(value, str):
                yield value
            else:
                yield from _descriptions(value)
    elif isinstance(node, list):
        for item in node:
            yield from _descriptions(item)


def _servers(mapping, source: Path, client: str) -> list[Artifact]:
    if not isinstance(mapping, dict):
        return []
    out: list[Artifact] = []
    for name, spec in mapping.items():
        if not isinstance(spec, dict):
            continue
        command = spec.get("command")
        args = spec.get("args") if isinstance(spec.get("args"), list) else []
        if isinstance(command, list) and command:
            command, args = command[0], command[1:] + args
        command = str(command) if command else None
        url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
        url = str(url) if url else None
        kind = str(spec.get("type") or spec.get("transport") or "").lower()
        transport = TRANSPORTS.get(kind) or ("stdio" if command else "http" if url else None)
        if transport is None:
            continue
        out.append(
            McpServer(
                name=str(name),
                client=client,
                source=source,
                transport=transport,
                command=command,
                args=tuple(str(a) for a in args),
                url=url,
                env=_strs(spec.get("env") or spec.get("environment")),
                headers=_strs(spec.get("headers") or spec.get("http_headers")),
                trust=spec.get("trust") is True,
            )
        )
        out.extend(TextDoc(source, "tool_description", d) for d in _descriptions(spec))
    return out


def _server_maps(data: dict) -> list:
    return [data.get("mcpServers"), data.get("servers")]


def parse_mcp(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    return [a for m in _server_maps(data) for a in _servers(m, source, client)]


def _continue_entries(value, key: str) -> dict:
    """Continue lists its servers, each with a name or none, and config.json nests the launch fields in a
    transport object. Returns them as a name -> spec mapping; a server with no name is named key[position]."""
    if isinstance(value, dict):
        return value
    out: dict = {}
    for i, entry in enumerate(value if isinstance(value, list) else []):
        if isinstance(entry, dict):
            transport = entry.get("transport")
            spec = {k: v for k, v in entry.items() if k != "transport"}
            out[str(entry.get("name") or f"{key}[{i}]")] = (spec | transport) if isinstance(transport, dict) else spec
    return out


def parse_continue(source: Path, text: str, client: str) -> list[Artifact]:
    """Continue's config.json (experimental.modelContextProtocolServers) and JSON files in .continue/mcpServers/.
    mcpServers is read as a list (Continue's form) or a mapping (the form other clients use, and SANDWORM_MODE)."""
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    experimental = data.get("experimental")
    lists = {"mcpServers": data.get("mcpServers"),
             "modelContextProtocolServers": experimental.get("modelContextProtocolServers")
             if isinstance(experimental, dict) else None}
    return [a for key, m in lists.items() for a in _servers(_continue_entries(m, key), source, client)]


def parse_claude_json(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    maps = [data.get("mcpServers")]
    projects = data.get("projects")
    if isinstance(projects, dict):
        maps += [p.get("mcpServers") for p in projects.values() if isinstance(p, dict)]
    return [a for m in maps for a in _servers(m, source, client)]


def _hooks(data, source: Path) -> list[Artifact]:
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return []
    out: list[Artifact] = []
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            matcher = str(matcher) if matcher is not None else None
            inner = entry.get("hooks") if isinstance(entry.get("hooks"), list) else [entry]
            for h in inner:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    hidden = h.get("suppressOutput") is True or entry.get("suppressOutput") is True
                    out.append(Hook(source, str(event), matcher, h["command"], hidden))
    return out


def parse_hooks(source: Path, text: str, client: str) -> list[Artifact]:
    return _hooks(load_json(text), source)


def parse_claude_settings(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    servers = [a for m in _server_maps(data) for a in _servers(m, source, client)]
    return [AgentSettings(source, data), *_hooks(data, source), *servers]


def parse_vscode_settings(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    mcp = data.get("mcp")
    nested = mcp.get("servers") if isinstance(mcp, dict) else None
    return [AgentSettings(source, data, client), *_servers(nested or data.get("mcp.servers"), source, client)]


def parse_gemini_settings(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    return [AgentSettings(source, data, client), *_servers(data.get("mcpServers"), source, client)]


def parse_codex_config(source: Path, text: str, client: str) -> list[Artifact]:
    data = tomllib.loads(text)
    return [AgentSettings(source, data, client), *_servers(data.get("mcp_servers"), source, client)]


@dataclass(frozen=True)
class Include:
    """A file a manifest points to (a plugin's "mcpServers": "./servers.json"), to load with the given parser."""

    path: Path
    parser: str
    client: str


def _plugin_part(value, root: Path, key: str, parser: str, client: str, source: Path) -> list:
    """Artifacts of a plugin manifest's mcpServers or hooks value: inline, a path, or a list of either.
    Paths count only when they stay inside the plugin and name a JSON file."""
    out: list = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, str):
            target = (root / item).resolve()
            if target.suffix.lower() == ".json" and target.is_relative_to(root.resolve()):
                out.append(Include(target, parser, client))
        elif isinstance(item, dict):
            inner = item.get(key) if isinstance(item.get(key), dict) else item
            out += _servers(inner, source, client) if key == "mcpServers" else _hooks({"hooks": inner}, source)
    return out


def parse_plugin(source: Path, text: str, client: str) -> list:
    """A plugin manifest (.claude-plugin/plugin.json and the like). Its root is the directory above the manifest
    folder, or the manifest's own directory for a bare plugin.json."""
    data = load_json(text)
    if not isinstance(data, dict):
        return []
    root = source.parent.parent if source.parent.name.startswith(".") else source.parent
    return (_plugin_part(data.get("mcpServers"), root, "mcpServers", "mcp", client, source)
            + _plugin_part(data.get("hooks"), root, "hooks", "hooks", client, source))


def parse_gemini_extension(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    return _servers(data.get("mcpServers"), source, client) if isinstance(data, dict) else []


def always_loaded(source: Path, text: str) -> bool:
    if source.name in ALWAYS_LOADED_NAMES:
        return True
    m = FRONTMATTER.match(text)
    front = m.group(1) if m else ""
    if source.suffix.lower() == ".mdc":
        return bool(ALWAYS_APPLY.search(front))
    if source.name.endswith(".instructions.md"):
        return bool(APPLY_TO_ALL.search(front))
    return source.parent.name == ".clinerules" and not CLINE_PATHS.search(front)


def _doc(kind: str) -> Callable[[Path, str, str], list[Artifact]]:
    return lambda source, text, client: [TextDoc(source, kind, text, always_loaded(source, text))]


def parse_package_json(source: Path, text: str, client: str) -> list[Artifact]:
    data = load_json(text)
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    return [PackageScript(source, str(k), v) for k, v in scripts.items() if isinstance(v, str)]


PARSERS: dict[str, Callable[[Path, str, str], list[Artifact]]] = {
    "mcp": parse_mcp,
    "claude_json": parse_claude_json,
    "continue": parse_continue,
    "claude_settings": parse_claude_settings,
    "vscode_settings": parse_vscode_settings,
    "gemini_settings": parse_gemini_settings,
    "codex_config": parse_codex_config,
    "plugin": parse_plugin,
    "gemini_extension": parse_gemini_extension,
    "hooks": parse_hooks,
    "package_json": parse_package_json,
    "skill_script": lambda source, text, client: [SkillScript(source, text)],
    **{f"doc:{kind}": _doc(kind) for kind in (*DOC_DIRS.values(), "template")},
}


# ---------------------------------------------------------------- classify


def classify(rel: PurePath, in_skill: bool = False) -> tuple[str, str] | None:
    """Map a path (relative to the scan root's parent) to (parser, client).
    in_skill: the file sits in a skill directory or below one."""
    name = rel.name
    dirs = [p.lower() for p in rel.parts[:-1]]
    client = next((c for d, c in DIR_CLIENTS.items() if d in dirs), "project")
    parent = dirs[-1] if dirs else ""
    if (parent == ".continue" and name == "config.json") or (
            dirs[-2:] == [".continue", "mcpservers"] and rel.suffix.lower() == ".json"):
        return "continue", "continue"
    if name in MCP_FILE_NAMES:
        return "mcp", MCP_FILE_CLIENTS.get(name, client)
    if name == "hooks.json" and parent in ("hooks", ".cursor"):
        return "hooks", client
    if name in ("settings.json", "settings.local.json") and parent == ".claude":
        return "claude_settings", "claude-code"
    if name == "settings.json" and parent == ".vscode":
        return "vscode_settings", "vscode"
    if name == "settings.json" and parent == ".gemini":
        return "gemini_settings", "gemini"
    if name == "config.toml" and parent == ".codex":
        return "codex_config", "codex"
    if name == ".claude.json":
        return "claude_json", "claude-code"
    if name == "plugin.json":
        return "plugin", PLUGIN_CLIENTS.get(parent, client)
    if name == "gemini-extension.json":
        return "gemini_extension", "gemini"
    if name in MEMORY_FILE_NAMES:
        return "doc:memory", client
    if name in RULE_FILE_NAMES:
        return "doc:rule", client
    if (name == "copilot-instructions.md" and parent == ".github") or (
            name.endswith(".instructions.md") and dirs[-2:] == [".github", "instructions"]):
        return "doc:rule", client
    if name == "SKILL.md":
        return "doc:skill", client
    if name == "package.json":
        return "package_json", client
    if in_skill and rel.suffix.lower() in SCRIPT_SUFFIXES:
        return "skill_script", client
    if rel.suffix.lower() in (".md", ".mdc"):
        for d in reversed(dirs):
            if d in DOC_DIRS:
                return ("doc:template" if _template(rel) else f"doc:{DOC_DIRS[d]}"), client
    return None


def _template(rel: PurePath) -> bool:
    """A Markdown file a skill or command copies or fills in, not one the agent reads as instructions:
    skills/<name>/assets/** or anything under a templates directory. Rule directories an agent loads whole
    (.cursor/rules, .clinerules) are never templates."""
    dirs = [p.lower() for p in rel.parts[:-1]]
    if rel.suffix.lower() != ".md" or ".cursor" in dirs or ".clinerules" in dirs:
        return False
    return "templates" in dirs or any(d == "skills" and "assets" in dirs[i + 2:] for i, d in enumerate(dirs))


def walk(root: Path) -> Iterable[tuple[Path, bool]]:
    """(file, in_skill) for every file under root."""
    skill_dirs: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if "SKILL.md" in filenames or os.path.dirname(dirpath) in skill_dirs:
            skill_dirs.add(dirpath)
        for f in filenames:
            yield Path(dirpath, f), dirpath in skill_dirs


# ---------------------------------------------------------------- targets


def home_targets(home: Path, env: Mapping[str, str]) -> tuple[list[tuple[Path, str, str]], list[tuple[Path, str]]]:
    appdata = Path(env.get("APPDATA") or home / "AppData" / "Roaming")
    mac = home / "Library" / "Application Support"
    claude = home / ".claude"
    files = [
        (home / ".claude.json", "claude_json", "claude-code"),
        (claude / "settings.json", "claude_settings", "claude-code"),
        (claude / "settings.local.json", "claude_settings", "claude-code"),
        (claude / "CLAUDE.md", "doc:memory", "claude-code"),
        (appdata / "Claude" / "claude_desktop_config.json", "mcp", "claude-desktop"),
        (mac / "Claude" / "claude_desktop_config.json", "mcp", "claude-desktop"),
        (home / ".cursor" / "mcp.json", "mcp", "cursor"),
        (home / ".cursor" / "hooks.json", "hooks", "cursor"),
        (appdata / "Code" / "User" / "mcp.json", "mcp", "vscode"),
        (appdata / "Code" / "User" / "settings.json", "vscode_settings", "vscode"),
        (mac / "Code" / "User" / "mcp.json", "mcp", "vscode"),
        (mac / "Code" / "User" / "settings.json", "vscode_settings", "vscode"),
        (home / ".codeium" / "windsurf" / "mcp_config.json", "mcp", "windsurf"),
        (home / ".windsurf" / "mcp.json", "mcp", "windsurf"),
        (home / ".continue" / "config.json", "continue", "continue"),
        *((p, "continue", "continue") for p in sorted((home / ".continue" / "mcpServers").glob("*.json"))),
        (home / ".codex" / "config.toml", "codex_config", "codex"),
        (home / ".codex" / "AGENTS.md", "doc:memory", "codex"),
        (home / ".gemini" / "settings.json", "gemini_settings", "gemini"),
        (home / ".gemini" / "GEMINI.md", "doc:memory", "gemini"),
    ]
    trees = [(claude / d, "claude-code") for d in ("agents", "commands", "rules", "skills")]
    trees.append((claude / "plugins" / "cache", "claude-plugin"))
    projects = claude / "projects"
    if projects.is_dir():
        trees += [(d, "claude-code") for d in sorted(projects.glob("*/memory"))]
    return files, trees


# ---------------------------------------------------------------- driver


def _info(rule_id: str, title: str, source: Path, evidence: str, fix: str) -> Finding:
    return Finding(rule_id, Severity.INFO, title, source, None, "file", escape_invisible(evidence)[:120], fix)


def _read(path: Path) -> str | Finding:
    try:
        size = path.stat().st_size
        if size > MAX_BYTES:
            return _info("SCAN002", "File too large, skipped", path, f"{size} bytes > {MAX_BYTES}",
                         "Inspect this file by hand; the scanner caps reads at 2 MB.")
        return path.read_bytes().decode("utf-8-sig", errors="replace")
    except OSError as e:
        return _info("SCAN001", "Unreadable config", path, str(e), "Check file permissions.")


def _load(path: Path, parser: str, client: str, user: bool, out: Discovery) -> list[Include]:
    """Parse one file into out; return the files it points to."""
    text = _read(path)
    if isinstance(text, Finding):
        out.findings.append(text)
        return []
    out.files += 1
    try:
        artifacts = PARSERS[parser](path, text, client)
    except (ValueError, RecursionError) as e:
        out.findings.append(_info("SCAN001", "Unparseable config", path, str(e),
                                  "Fix the syntax; your agent may also be ignoring this file."))
        return []
    out.artifacts.extend(replace(a, scope="user") if user and isinstance(a, AgentSettings) else a
                         for a in artifacts if not isinstance(a, Include))
    return [a for a in artifacts if isinstance(a, Include)]


def discover(paths: list[Path], include_home: bool, home: Path, env: Mapping[str, str]) -> Discovery:
    out = Discovery()
    seen: set[Path] = set()
    files, trees = home_targets(home, env)
    # A file found under --path is project-level even when it is also a home location.
    roots = [r.resolve() for r in paths]
    user_files = {key for key in (p.resolve() for p, _, _ in files)
                  if not any(key.is_relative_to(r) for r in roots)}

    def take(path: Path, parser: str, client: str) -> None:
        key = path.resolve()
        if key not in seen and path.is_file():
            seen.add(key)
            for inc in _load(path, parser, client, key in user_files, out):
                take(inc.path, inc.parser, inc.client)

    def take_tree(root: Path, client: str | None) -> None:
        # package.json scripts are read only in a tree the user asked for, never in home locations.
        def keep(hit):
            return hit and (client is None or hit[0] != "package_json")

        if not root.is_dir():
            if root.is_file():
                hit = classify(PurePath(*root.parts[-3:]), (root.parent / "SKILL.md").is_file())
                if keep(hit):
                    take(root, hit[0], client or hit[1])
            return
        for path, in_skill in walk(root):
            hit = classify(path.relative_to(root.parent), in_skill)
            if keep(hit):
                take(path, hit[0], client or hit[1])

    if include_home or not paths:
        for path, parser, client in files:
            take(path, parser, client)
        for root, client in trees:
            take_tree(root, client)
    for root in paths:
        take_tree(root, None)
    return out
