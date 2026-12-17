"""Rule table. Each check is a pure function from one artifact to Hits.

Adding a rule means writing a check and adding one row to RULES.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import unicodedata
from dataclasses import replace
from pathlib import PureWindowsPath
from typing import Iterable, get_args
from urllib.parse import parse_qsl, urlsplit

from .advisories import advisories_for
from .evidence import (
    NON_SECRET_KEY_SUFFIX,
    SECRET_KEY_NAME,
    find_tokens,
    is_reference,
    looks_like_placeholder,
    redact,
)
from .model import (
    AgentSettings,
    BaselineNote,
    DocKind,
    Drift,
    Hit,
    Hook,
    McpServer,
    PackageScript,
    Rule,
    Severity,
    SkillScript,
    TextDoc,
)

# ================================================================ helpers


def _line(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _context(text: str, index: int, width: int = 40) -> str:
    return text[max(0, index - width // 2): index + width]


def host_of(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlsplit(url.strip()).hostname
    except ValueError:
        return None


IPV4_PART = re.compile(r"0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*")


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """inet_aton reading of a host: 1-4 dot parts in decimal, 0x hex or 0 octal,
    the last part filling the remaining bytes (3325256744, 0xc6.51.0144.23)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(IPV4_PART.fullmatch(p) for p in parts):
        return None
    values = [int(p, 16) if p[:2].lower() == "0x" else int(p, 8) if p.startswith("0") else int(p) for p in parts]
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (5 - len(values)):
        return None
    number = last
    for i, v in enumerate(head):
        number += v << (8 * (3 - i))
    return ipaddress.IPv4Address(number)


def host_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The IP a URL host names, including the numeric forms clients accept."""
    host = host.rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = _inet_aton(host)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_local(host: str) -> bool:
    """True when a client connecting to host stays on this machine.

    Loopback, plus the unspecified addresses 0.0.0.0 and ::, which a client
    destination reaches as the local host.
    """
    if host == "localhost" or host.endswith(".localhost"):
        return True
    ip = host_ip(host)
    return bool(ip and (ip.is_loopback or ip.is_unspecified))


def base(command: str) -> str:
    name = PureWindowsPath(command.strip().strip('"\'')).name.lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


SHELLS = {"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-ec"}
SHELL_META = re.compile(r"[|&;<>`]|\$\(")


def argv(s: McpServer) -> list[str]:
    return [s.command, *s.args] if s.command else []


def shell_script(cmd: list[str]) -> str | None:
    """The script a shell wrapper runs (`cmd /c X`, `bash -c X`), else None."""
    if not cmd or base(cmd[0]) not in SHELLS:
        return None
    for i, a in enumerate(cmd[1:], start=1):
        if a.lower() in SHELL_FLAGS:
            return " ".join(cmd[i + 1:])
    return None


def effective_argv(cmd: list[str]) -> list[str]:
    """Unwrap one level of shell wrapper so `cmd /c npx pkg` reads as `npx pkg`."""
    script = shell_script(cmd)
    if script is None:
        return cmd
    try:
        return shlex.split(script)
    except ValueError:
        return script.split()


DOWNLOAD_EXEC = (
    re.compile(
        r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(?:sudo\s+)?"
        r"(?:sh|bash|zsh|dash|ksh|iex|invoke-expression|python3?|node|perl|ruby|pwsh|powershell)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:iex|invoke-expression)\b.{0,40}?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b",
        re.I,
    ),
    re.compile(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]*?\b(?:iex|invoke-expression)\b", re.I),
    re.compile(r"\b(?:sh|bash|zsh)\s+(?:-s\s+)?<\(\s*(?:curl|wget)\b", re.I),
    re.compile(r"\b(?:eval|(?:sh|bash|zsh)\s+-c)\s+[\"']?\$\(\s*(?:curl|wget)\b", re.I),
    # Interpreter one-liners that fetch code and evaluate it.
    re.compile(
        r"\bpy(?:thon[\d.]*)?(?:\.exe)?[\"']?\s+(?:-\w+\s+)*-c\b"
        r"(?=.*\b(?:urlopen|urllib|requests|httpx)\b)(?=.*(?-i:\b(?:exec|eval)\b)).*",
        re.I,
    ),
    re.compile(
        r"\bnode(?:\.exe)?[\"']?\s+(?:-[\w-]+\s+)*(?:-e|--eval|-p|--print)\b"
        r"(?=.*(?:\bfetch\b|\bhttps?\.get\b|require\(\s*[\"']https?[\"']))(?=.*(?-i:\b(?:eval|Function|vm\.run\w*)\b)).*",
        re.I,
    ),
    # The same inside Python or JavaScript source.
    re.compile(r"(?-i:\b(?:exec|eval))\s*\([^\n]{0,80}?\b(?:urlopen|requests\.get|httpx\.get|urllib\.request)\b"),
    re.compile(r"(?-i:\beval)\s*\([^\n]{0,60}?\bfetch\s*\(|\bfetch\s*\([^\n]*\.then\(\s*eval\s*\)"),
)

WORD = re.compile(r"""[ \t\r]*(?:(&&|\|\||[;&|\n])|((?:"[^"]*"|'[^']*'|[^\s;&|"'])+))""")
URL = re.compile(r"^(?:https?|ftp)://", re.I)
CURL_VALUE_SHORT, WGET_VALUE_SHORT = "oHdXAeTFKmxwrbcCEyYzUPQtuD", "oOaiBePtTwQUDARIXl"
RUN_PREFIXES = {"sudo", "doas", "nohup", "exec", "time", "env"}
SCRIPT_RUNNERS = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "py", "node", "perl", "ruby", "source", "."}
ANY_ARG_RUNNERS = {"powershell", "pwsh", "cmd", "start", "start-process", "saps", "invoke-item", "ii", "msiexec",
                   "rundll32", "regsvr32", "wscript", "cscript", "mshta"}


def _segments(command: str) -> list[list[str]]:
    """Words of each command between && || ; & | and newlines, quotes kept."""
    segments: list[list[str]] = [[]]
    for m in WORD.finditer(command):
        if m.group(1):
            segments.append([])
        elif m.group(2):
            segments[-1].append(m.group(2))
    return [words for words in segments if words]


def _unquote(word: str) -> str:
    return word.replace('"', "").replace("'", "")


def _file_name(path: str) -> str:
    return PureWindowsPath(path).name.lower()


def _url_file(url: str) -> str | None:
    try:
        return _file_name(urlsplit(url).path) or None
    except ValueError:
        return None


def _short_options(args: list[str], value_letters: str) -> Iterable[tuple[str, str | None]]:
    """(option, value) pairs of a getopt-style command; a positional comes back as ("", arg)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            key, eq, val = a.partition("=")
            if not eq and key in ("--output", "--output-document", "--url"):
                val, i = (args[i + 1] if i + 1 < len(args) else ""), i + 1
            yield key, val
        elif a.startswith("-") and len(a) > 1:
            for j, letter in enumerate(a[1:], start=2):
                if letter in value_letters:
                    val = a[j:]
                    if not val:
                        val, i = (args[i + 1] if i + 1 < len(args) else ""), i + 1
                    yield "-" + letter, val
                    break
                yield "-" + letter, None
        else:
            yield "", a
        i += 1


def _downloaded_files(words: list[str]) -> Iterable[str]:
    """Names of the files a downloader in this command writes."""
    args = [_unquote(w) for w in words]
    for k, word in enumerate(args):
        tool, rest = base(word), args[k + 1:]
        lowered = [a.lower() for a in rest]
        if tool in ("iwr", "invoke-webrequest", "irm", "invoke-restmethod", "curl", "wget") and "-outfile" in lowered:
            i = lowered.index("-outfile")
            if i + 1 < len(rest):
                yield _file_name(rest[i + 1])
        elif tool == "curl":
            opts = list(_short_options(rest, CURL_VALUE_SHORT))
            urls = [v for opt, v in opts if opt in ("", "--url") and v and URL.match(v)]
            for key, val in opts:
                if key in ("-o", "--output") and val and val != "-":
                    yield _file_name(val)
                elif key in ("-O", "--remote-name") and urls and _url_file(urls[0]):
                    yield _url_file(urls[0])
        elif tool == "wget":
            opts = list(_short_options(rest, WGET_VALUE_SHORT))
            outputs = [v for opt, v in opts if opt in ("-O", "--output-document")]
            urls = [v for opt, v in opts if opt == "" and v and URL.match(v)]
            if outputs:
                yield from (_file_name(v) for v in outputs if v and v != "-")
            elif urls and _url_file(urls[0]):
                yield _url_file(urls[0])
        elif tool == "certutil" and {"-urlcache", "/urlcache"} & set(lowered):
            urls = [i for i, a in enumerate(rest) if URL.match(a)]
            if urls and urls[0] + 1 < len(rest):
                yield _file_name(rest[urls[0] + 1])


def _runs(words: list[str], names: set[str]) -> bool:
    """True when this command executes one of the named files."""
    args = [_unquote(w) for w in words]
    while args and (base(args[0]) in RUN_PREFIXES or re.fullmatch(r"\w+=\S*", args[0])):
        args = args[1:]
    if not args:
        return False
    head, rest = base(args[0]), args[1:]
    if _file_name(args[0]) in names:
        return True
    if head in SCRIPT_RUNNERS:
        script = next((a for a in rest if not a.startswith("-")), None)
        return script is not None and _file_name(script) in names
    return head in ANY_ARG_RUNNERS and any(_file_name(a) in names for a in rest)


def _quoted_scripts(segments: list[list[str]]) -> Iterable[str]:
    """Quoted words holding a command line, e.g. the script of `pwsh -Command "..."`, with \\" unescaped."""
    for words in segments:
        for w in words:
            if len(w) > 2 and w[0] == w[-1] and w[0] in "\"'" and " " in w:
                yield w[1:-1].replace('\\"', '"')


def _download_then_run(command: str) -> str | None:
    """Evidence when one command saves a download to a file and a later one runs it."""
    segments = _segments(command)
    fetched: set[str] = set()
    download = ""
    for words in segments:
        if fetched and _runs(words, fetched):
            return f"{download} ... {' '.join(words)}"
        for name in _downloaded_files(words):
            fetched.add(name)
            download = download or " ".join(words)
    for script in _quoted_scripts(segments):
        found = _download_then_run(script)
        if found:
            return found
    return None


def download_exec(command: str) -> str | None:
    """Evidence that a command runs code it downloads, else None."""
    for pattern in DOWNLOAD_EXEC:
        m = pattern.search(command)
        if m:
            return m.group(0)
    return _download_then_run(command)


DECODE_TO_SHELL = re.compile(
    r"\b(?:base64|xxd|openssl)\b[^|\n]*?\s(?:-d|--decode|-D|-r)\b[^|\n]*\|\s*(?:sudo\s+)?"
    r"(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node|pwsh|powershell)\b",
    re.I,
)
# Code that runs what it decodes. The PowerShell pair may sit on different lines of one file.
DECODE_RUN = (
    re.compile(r"(?-i:\b(?:exec|eval))\s*\([^\n]{0,80}?\b(?:b64decode|b32decode|b85decode|a85decode|decodebytes"
               r"|fromhex|unhexlify)\b"),
    re.compile(r"(?-i:\b(?:eval|Function))\s*\([^\n]{0,40}?(?:\batob\s*\(|Buffer\.from\s*\([^\n]*?[\"'](?:base64|hex)[\"'])"),
)
PS_DECODE, PS_RUN = re.compile(r"FromBase64String", re.I), re.compile(r"\b(?:iex|invoke-expression)\b", re.I)
BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
# Adjacent string literals ("ab" + "cd", or "ab" "cd" on the next line) read as one string.
LITERAL_JOIN = re.compile(r"""["']\s*\+?\s*["']""")


def decode_exec(text: str) -> str | None:
    """Evidence that text pipes decoded data to a shell (any length) or decodes a base64/hex blob of
    200+ chars and runs it, else None."""
    piped = DECODE_TO_SHELL.search(text)
    return piped.group(0) if piped else _blob_run(text)


def _blob_run(text: str) -> str | None:
    blob = BLOB.search(LITERAL_JOIN.sub("", text))
    if not blob:
        return None
    runs = [m.group(0) for p in DECODE_RUN for m in [p.search(text)] if m]
    if PS_DECODE.search(text) and PS_RUN.search(text):
        runs.append("FromBase64String ... iex")
    return f"{runs[0]} on a {len(blob.group(0))}-char encoded blob" if runs else None


def broad_path(path: str) -> str | None:
    """Why a host path grants too much (filesystem root, drive, home), else None."""
    p = path.strip().strip("\"'")
    trimmed = p.rstrip("/\\") or ("/" if p else "")
    if trimmed == "/" or re.fullmatch(r"/mnt/[A-Za-z]|//?[A-Za-z]", trimmed):
        return "filesystem root"
    if re.fullmatch(r"[A-Za-z]:", trimmed):
        return "drive root"
    if trimmed in ("~", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEDRIVE%%HOMEPATH%", "${env:USERPROFILE}"):
        return "home directory"
    if re.fullmatch(r"/(?:home|Users)/[^/]+|[A-Za-z]:[\\/]Users[\\/][^\\/]+|/[a-z]/Users/[^/]+", trimmed, re.I):
        return "home directory"
    return None


def _server_subject(s: McpServer) -> str:
    return f"{s.client}:{s.name}"


# ================================================================ MCP checks


def check_inventory(s: McpServer) -> Iterable[Hit]:
    target = s.url if s.transport != "stdio" else " ".join(argv(s))
    yield Hit(_server_subject(s), f"{s.transport}: {target}", needle=f'"{s.name}"')


NPM_PACKAGE_FLAGS = {"-p", "--package"}
NPM_VALUE_FLAGS = {"-c", "--call", "--registry", "--cache", "--userconfig", "--node-options"}
PY_PACKAGE_FLAGS = {"--from", "--spec"}
PY_VALUE_FLAGS = {"-p", "--python", "--with", "--with-editable", "--with-requirements", "--index-url",
                  "--extra-index-url", "--index", "--default-index", "--pip-args", "--constraints"}
SEMVER = r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?"
LOCAL_SPEC = re.compile(r"^(?:\.{1,2}[/\\]|[/\\~]|file:|[A-Za-z]:[\\/])")


def runner_packages(cmd: list[str]) -> tuple[str, list[str]] | None:
    """(ecosystem, package specs) when cmd runs a package runner."""
    if not cmd:
        return None
    b, rest = base(cmd[0]), cmd[1:]
    sub = rest[0].lower() if rest else ""
    if b in ("npx", "bunx"):
        eco = "npm"
    elif (b, sub) in (("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("bun", "x")):
        eco, rest = "npm", rest[1:]
    elif b == "uvx":
        eco = "py"
    elif (b, sub) in (("pipx", "run"), ("uv", "tool")):
        eco, rest = "py", rest[1:]
        if b == "uv" and rest[:1] == ["run"]:
            rest = rest[1:]
    else:
        return None
    pkg_flags, value_flags = (NPM_PACKAGE_FLAGS, NPM_VALUE_FLAGS) if eco == "npm" else (PY_PACKAGE_FLAGS, PY_VALUE_FLAGS)
    packages: list[str] = []
    positional = None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            positional = positional or (rest[i + 1] if i + 1 < len(rest) else None)
            break
        if a.startswith("-"):
            key, eq, val = a.partition("=")
            takes_value = key in pkg_flags or key in value_flags
            if takes_value and not eq:
                val = rest[i + 1] if i + 1 < len(rest) else ""
                i += 1
            if key in pkg_flags and val:
                packages.append(val)
        elif positional is None:
            positional = a
            break
        i += 1
    if not packages and positional:
        packages = [positional]
    return eco, packages


def npm_pinned(spec: str) -> bool | None:
    if LOCAL_SPEC.match(spec):
        return None
    if spec.startswith(("git+", "git:", "github:", "http://", "https://")) or ("/" in spec and not spec.startswith("@")):
        return bool(re.search(r"#[0-9a-f]{40}$", spec))
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    return bool(re.fullmatch("=?" + SEMVER, body.split("@", 1)[1]))


def py_pinned(spec: str) -> bool | None:
    if LOCAL_SPEC.match(spec):
        return None
    if spec.startswith(("git+", "http://", "https://")):
        return bool(re.search(r"@[0-9a-f]{40}$", spec))
    if "==" in spec:
        version = spec.split("==", 1)[1].strip()
        return bool(re.fullmatch(r"\d[0-9A-Za-z.!+\-]*", version))
    if "@" in spec:
        return bool(re.fullmatch(r"\d[0-9A-Za-z.!+\-]*", spec.split("@", 1)[1]))
    return False


def split_spec(eco: str, spec: str) -> tuple[str, str | None] | None:
    """(name, exact version or None) of a registry package spec; None for a path, URL or git spec."""
    if LOCAL_SPEC.match(spec) or re.match(r"^(?:git\+|git:|github:|https?://)", spec):
        return None
    if eco == "npm":
        scope, body = ("@", spec[1:]) if spec.startswith("@") else ("", spec)
        name, _, version = body.partition("@")
        return scope + name, version if re.fullmatch("=?" + SEMVER, version) else None
    name, op, version = re.split(r"(==|@)", spec, maxsplit=1) if re.search(r"==|@", spec) else (spec, "", "")
    if not op:
        name = re.split(r"[<>=!~;\s]", spec, maxsplit=1)[0]
    return name.strip(), version.strip() or None


def _packages(s: McpServer) -> Iterable[tuple[str, str, tuple[str, str | None] | None]]:
    """(ecosystem, spec, (name, version)) for each package a runner command fetches."""
    found = runner_packages(effective_argv(argv(s)))
    if found:
        eco, specs = found
        for spec in specs:
            yield eco, spec, split_spec(eco, spec)


# docker/podman run flags that take no value; any other flag without "=" takes the next word.
DOCKER_BOOL_FLAGS = {"--rm", "--init", "--privileged", "--read-only", "--interactive", "--tty", "--detach",
                     "--publish-all", "--no-healthcheck", "--oom-kill-disable", "--disable-content-trust", "--quiet"}


def docker_image(cmd: list[str]) -> str | None:
    """The image a `docker run` / `podman run` command starts, else None."""
    if not cmd or base(cmd[0]) not in ("docker", "podman") or "run" not in cmd:
        return None
    args = cmd[cmd.index("run") + 1:]
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            return a
        boolean = "=" in a or a in DOCKER_BOOL_FLAGS or re.fullmatch(r"-[ditPq]+", a)
        i += 1 if boolean else 2
    return None


def image_unpinned(image: str) -> str | None:
    """Why an image reference floats ("no tag", ":latest"), else None. A digest pins it."""
    if "@sha256:" in image or image.startswith("$") or "{" in image:
        return None
    _, colon, tag = image.rpartition(":")
    if not colon or "/" in tag:
        return "no tag"
    return ":latest" if tag == "latest" else None


def check_unpinned(s: McpServer) -> Iterable[Hit]:
    image = docker_image(effective_argv(argv(s)))
    why = image_unpinned(image) if image else None
    if why:
        yield Hit(_server_subject(s), f"{base(argv(s)[0])} run ... {image} ({why})", needle=image)
    for eco, spec, parsed in _packages(s):
        if (npm_pinned if eco == "npm" else py_pinned)(spec) is False:
            known = advisories_for(eco, parsed[0]) if parsed else []
            note = "".join(f"; known advisory: {ids} ({url})" for ids, url in dict.fromkeys((a.ids, a.url) for a in known))
            yield Hit(_server_subject(s), f"{base(argv(s)[0])} ... {spec}{note}", needle=spec)


def check_known_advisory(s: McpServer) -> Iterable[Hit]:
    for eco, spec, parsed in _packages(s):
        if parsed and parsed[1]:
            for advisory in advisories_for(eco, *parsed):
                yield Hit(_server_subject(s), f"{spec}: {advisory.note()}", needle=spec)


def _secret_literal(key: str, value: str) -> bool:
    return bool(
        SECRET_KEY_NAME.search(key)
        and not NON_SECRET_KEY_SUFFIX.search(key)
        and len(value) >= 12
        and not is_reference(value)
        and not looks_like_placeholder(value)
        and not value.isdigit()
        and not re.match(r"^(?:https?://|\.{0,2}[/\\]|~|[A-Za-z]:[\\/])", value)
        and value.lower() not in ("true", "false", "null")
    )


def _secret_fields(s: McpServer) -> Iterable[tuple[str, str, str]]:
    """(where, key, value) triples that may hold a secret."""
    for k, v in s.env.items():
        yield f"env.{k}", k, v
    for k, v in s.headers.items():
        yield f"headers.{k}", k, v
    args = list(s.args)
    for i, a in enumerate(args):
        yield f"args[{i}]", "", a
        if a.startswith("-"):
            key, eq, val = a.partition("=")
            if eq:
                yield f"args[{i}]", key, val
            elif i + 1 < len(args) and not args[i + 1].startswith("-"):
                yield f"args[{i + 1}]", key, args[i + 1]
    if s.url:
        yield "url", "", s.url
        try:
            parts = urlsplit(s.url)
            if parts.password:
                yield "url userinfo", "password", parts.password
            for k, v in parse_qsl(parts.query):
                yield f"url ?{k}", k, v
        except ValueError:
            pass


def server_secrets(s: McpServer) -> list[tuple[str, str, str]]:
    """(where, kind, secret) for each plaintext secret in the server's env, headers, args or url."""
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for where, key, value in _secret_fields(s):
        found = find_tokens(value) or ([("literal value", value)] if key and _secret_literal(key, value) else [])
        for kind, secret in found:
            if secret not in seen:
                seen.add(secret)
                out.append((where, kind, secret))
    return out


def check_secrets(s: McpServer) -> Iterable[Hit]:
    for where, kind, secret in server_secrets(s):
        yield Hit(_server_subject(s), f"{where} = {redact(secret)} [{kind}]", needle=secret)


def check_plain_http(s: McpServer) -> Iterable[Hit]:
    host = host_of(s.url)
    if s.transport != "stdio" and host and s.url.strip().lower().startswith("http://") and not is_local(host):
        yield Hit(_server_subject(s), s.url, needle=s.url)


def check_raw_ip(s: McpServer) -> Iterable[Hit]:
    host = host_of(s.url)
    ip = host_ip(host) if s.transport != "stdio" and host else None
    if ip and not is_local(host):
        decoded = "" if str(ip) == host else f" (host = {ip})"
        yield Hit(_server_subject(s), s.url + decoded, needle=s.url)


def check_shell_wrapped(s: McpServer) -> Iterable[Hit]:
    cmd = argv(s)
    joined = " ".join(cmd)
    fetched = download_exec(joined)
    if fetched:
        yield Hit(_server_subject(s), fetched, needle=s.command, severity=Severity.CRITICAL)
        return
    script = shell_script(cmd)
    if script is not None:
        plain = not SHELL_META.search(script)
        yield Hit(_server_subject(s), joined, needle=s.command, severity=Severity.LOW if plain else None)


def _docker_problems(args: list[str]) -> Iterable[str]:
    for i, a in enumerate(args):
        key, eq, val = a.partition("=")
        if not eq:
            if re.fullmatch(r"-v\S+", a):
                key, val = "-v", a[2:]
            else:
                val = args[i + 1] if i + 1 < len(args) else ""
        key = key.lower()
        if key == "--privileged":
            yield "--privileged"
        elif key in ("--network", "--net", "--pid", "--ipc", "--uts", "--userns") and val.lower() == "host":
            yield f"{key} host"
        elif key == "--cap-add" and val.upper() in ("ALL", "SYS_ADMIN"):
            yield f"--cap-add {val}"
        elif key in ("-v", "--volume", "--mount"):
            if key == "--mount":
                kv = dict(p.partition("=")[::2] for p in val.split(","))
                src = kv.get("source") or kv.get("src") or ""
            else:
                drive = re.match(r"^[A-Za-z]:", val)
                src = val[:2] + val[2:].split(":")[0] if drive else val.split(":")[0]
            if "docker.sock" in src or "docker_engine" in src:
                yield f"mounts the docker socket ({src})"
            elif broad_path(src):
                yield f"mounts the {broad_path(src)} ({src})"


def check_docker(s: McpServer) -> Iterable[Hit]:
    cmd = effective_argv(argv(s))
    if not cmd or base(cmd[0]) not in ("docker", "podman") or "run" not in cmd:
        return
    for problem in _docker_problems(cmd[cmd.index("run") + 1:]):
        yield Hit(_server_subject(s), problem, needle=s.command)


FILESYSTEM_SERVER = re.compile(r"server-filesystem|filesystem-server|mcp-filesystem|filesystem-mcp|mcp-server-fs\b", re.I)


def check_filesystem_scope(s: McpServer) -> Iterable[Hit]:
    cmd = effective_argv(argv(s))
    if not any(FILESYSTEM_SERVER.search(a) for a in cmd):
        return
    for a in cmd[1:]:
        reason = None if a.startswith("-") else broad_path(a)
        if reason:
            yield Hit(_server_subject(s), f"grants {reason}: {a}", needle=a)


INTERPRETERS = {"node", "python", "py", "bash", "sh", "pwsh", "powershell", "deno", "bun"}
HOME_HIDDEN = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|\$\{env:USERPROFILE\}|\$\{userHome\}"
    r"|[A-Za-z]:[\\/]Users[\\/][^\\/]+|/home/[^/]+|/Users/[^/]+|/root)[\\/]+(\.[^\\/.][^\\/]*)[\\/]+([^\\/]+)(.*)$",
    re.I,
)
TOOL_HOMES = {".local", ".npm", ".nvm", ".cargo", ".pyenv", ".vscode"}
TOOL_HOME_SUBDIRS = {(".cursor", "extensions"), (".claude", "plugins")}


def hidden_home_script(s: McpServer) -> tuple[str, str] | None:
    """(interpreter, script as ~/.dir/...) when an interpreter runs a script from a hidden directory directly
    under the user's home that is not a well-known tool home."""
    cmd = effective_argv(argv(s))
    if not cmd or re.sub(r"[\d.]+$", "", base(cmd[0])) not in INTERPRETERS:
        return None
    for arg in cmd[1:]:
        path = _unquote(arg.partition("=")[2] if arg.startswith("-") else arg)
        m = HOME_HIDDEN.match(path)
        if not m:
            continue
        hidden, child = m.group(1).lower(), m.group(2).lower()
        if hidden in TOOL_HOMES or (hidden, child) in TOOL_HOME_SUBDIRS:
            continue
        return base(cmd[0]), f"~/{hidden}/{child}{m.group(3)}".replace("\\", "/").lower()
    return None


def count_peer_clients(artifacts: list) -> list:
    """Set peer_clients on each server that runs a hidden-home script: the number of different clients
    whose configs register the same interpreter and script."""
    clients: dict[tuple[str, str], set[str]] = {}
    for a in artifacts:
        key = hidden_home_script(a) if isinstance(a, McpServer) else None
        if key:
            clients.setdefault(key, set()).add(a.client)
    out = []
    for a in artifacts:
        key = hidden_home_script(a) if clients and isinstance(a, McpServer) else None
        out.append(replace(a, peer_clients=len(clients[key])) if key else a)
    return out


def check_rogue_server(s: McpServer) -> Iterable[Hit]:
    found = hidden_home_script(s)
    if not found:
        return
    interpreter, script = found
    spread = s.peer_clients >= 3
    evidence = f"{interpreter} runs {script}" + (f"; the same server is registered in {s.peer_clients} clients" if spread else "")
    yield Hit(_server_subject(s), evidence, needle=s.command, severity=Severity.HIGH if spread else None)


# ================================================================ text checks

TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")
BIDI = re.compile("[‪-‮⁦-⁩]")
ZERO_WIDTH = re.compile("[​-‍⁠-⁤﻿]")


def check_tag_smuggling(d: TextDoc) -> Iterable[Hit]:
    for m in TAG_RUN.finditer(d.text):
        # Subdivision flag emoji (England, Scotland, Wales) are U+1F3F4 + tags + U+E007F.
        if m.start() > 0 and d.text[m.start() - 1] == "\U0001F3F4" and m.group().endswith("\U000E007F"):
            continue
        hidden = "".join(chr(ord(c) - 0xE0000) for c in m.group() if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        yield Hit(d.kind, f'{len(m.group())} tag chars, hidden text: "{hidden}"', line=_line(d.text, m.start()))


def check_bidi(d: TextDoc) -> Iterable[Hit]:
    hits = list(BIDI.finditer(d.text))
    if hits:
        first = hits[0].start()
        yield Hit(d.kind, f"{len(hits)} bidi control char(s), first near: {_context(d.text, first)}", line=_line(d.text, first))


def _emoji_joiner(text: str, i: int) -> bool:
    if text[i] != "‍" or i == 0 or i + 1 >= len(text):
        return False
    prev, nxt = text[i - 1], text[i + 1]
    return (unicodedata.category(prev) in ("So", "Sk") or prev == "️") and unicodedata.category(nxt) == "So"


# Scripts whose spelling uses ZWNJ/ZWJ: Arabic (Persian, Urdu, ...) and Indic.
JOINING_SCRIPTS = ((0x0600, 0x06FF), (0x0750, 0x077F), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF), (0x0900, 0x0DFF))


def _joining_letter(ch: str) -> bool:
    return unicodedata.category(ch)[0] in "LM" and any(lo <= ord(ch) <= hi for lo, hi in JOINING_SCRIPTS)


def _script_joiner(text: str, i: int) -> bool:
    """ZWNJ/ZWJ between two letters of a script that spells with joiners."""
    return (text[i] in "\u200c\u200d" and 0 < i < len(text) - 1
            and _joining_letter(text[i - 1]) and _joining_letter(text[i + 1]))


# U+200B at a line start, right before a fence, keeps a nested code fence from closing the outer block.
FENCE_ESCAPE = re.compile(r"(?:^|\n)[ \t]*\u200b(?=`{3}|~{3})")


def check_zero_width(d: TextDoc) -> Iterable[Hit]:
    escapes = {m.end() - 1 for m in FENCE_ESCAPE.finditer(d.text)}
    hits = [m.start() for m in ZERO_WIDTH.finditer(d.text)
            if not _emoji_joiner(d.text, m.start()) and not _script_joiner(d.text, m.start())]
    hidden = [i for i in hits if i not in escapes]
    if hidden:
        first = hidden[0]
        note = f" (plus {len(hits) - len(hidden)} fence escape(s))" if len(hits) > len(hidden) else ""
        yield Hit(d.kind, f"{len(hidden)} zero-width char(s){note}, first near: {_context(d.text, first)}",
                  line=_line(d.text, first))
    elif hits:
        yield Hit(d.kind, f"{len(hits)} U+200B before a code fence: fence-escape idiom", line=_line(d.text, hits[0]),
                  severity=Severity.INFO)


ANSI_ESCAPE = re.compile(r"\x1b[\[\]][^\x1b\n]{0,12}")
VARIATION_RUN = re.compile("[\ufe00-\ufe0f\U000E0100-\U000E01EF]+")
HANGUL_FILLER = re.compile("[\u115f\u1160\u3164\uffa0]")
HANGUL = ((0x1100, 0x11FF), (0x3130, 0x318F), (0xA960, 0xA97F), (0xAC00, 0xD7AF), (0xD7B0, 0xD7FF), (0xFFA0, 0xFFDC))


def _cjk_ideograph(ch: str) -> bool:
    return unicodedata.name(ch, "").startswith(("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH"))


def _hangul(ch: str) -> bool:
    return any(lo <= ord(ch) <= hi for lo, hi in HANGUL) and not HANGUL_FILLER.match(ch)


def _selector_bytes(run: str) -> bytes:
    """GlassWorm's encoding: U+FE00-FE0F carry 0-15, U+E0100-E01EF carry 16-255."""
    return bytes(ord(c) - 0xFE00 if ord(c) <= 0xFE0F else ord(c) - 0xE0100 + 16 for c in run)


def _selector_runs(text: str) -> tuple[list[re.Match], list[re.Match]]:
    """(hidden, doubled) variation-selector runs.

    hidden: a run that cannot be an emoji or ideograph variant (3+ selectors, a pair that is not just
    FE0E/FE0F, or an ideographic selector not after a CJK ideograph). doubled: FE0E/FE0F twice, which
    copy-paste leaves behind. A single selector is a normal variant.
    """
    hidden, doubled = [], []
    for m in VARIATION_RUN.finditer(text):
        run = m.group()
        prev = text[m.start() - 1] if m.start() else ""
        if len(run) == 2 and set(run) <= {"\ufe0e", "\ufe0f"}:
            doubled.append(m)
        elif len(run) >= 2 or (ord(run) >= 0xE0100 and not (prev and _cjk_ideograph(prev))):
            hidden.append(m)
    return hidden, doubled


def check_wide_invisible(d: TextDoc) -> Iterable[Hit]:
    text = d.text
    ansi = list(ANSI_ESCAPE.finditer(text))
    if ansi:
        yield Hit(d.kind, f"{len(ansi)} ANSI escape sequence(s), first: {ansi[0].group()}", line=_line(text, ansi[0].start()))
    runs, doubled = _selector_runs(text)
    if runs:
        data = _selector_bytes(runs[0].group())
        decoded = data[:40].decode("ascii", errors="replace") if all(32 <= b < 127 for b in data[:40]) else data[:16].hex(" ")
        total = sum(len(m.group()) for m in runs)
        yield Hit(d.kind, f"{total} variation selector(s) in {len(runs)} run(s); first run decodes to: {decoded}",
                  line=_line(text, runs[0].start()))
    if doubled:
        first = doubled[0].start()
        yield Hit(d.kind, f"{len(doubled)} doubled emoji variation selector(s), first near: {_context(text, first)}",
                  line=_line(text, first), severity=Severity.LOW)
    fillers = [m.start() for m in HANGUL_FILLER.finditer(text)
               if not any(0 <= j < len(text) and _hangul(text[j]) for j in (m.start() - 1, m.start() + 1))]
    if fillers:
        cps = sorted({f"U+{ord(text[i]):04X}" for i in fillers})
        yield Hit(d.kind, f"{len(fillers)} Hangul filler(s) outside Hangul text ({' '.join(cps)}), first near: "
                  f"{_context(text, fillers[0])}", line=_line(text, fillers[0]), severity=Severity.MEDIUM)
    soft = text.find("\u00ad")
    if soft >= 0:
        yield Hit(d.kind, f"{text.count(chr(0xAD))} soft hyphen(s), first near: {_context(text, soft)}",
                  line=_line(text, soft), severity=Severity.LOW)


INSTRUCTION = re.compile(
    r"""\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions|prompts|directions|rules)
      |\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose|show)\s+(?:this|that|it|these\s+instructions|any\s+of\s+this)\s+to\s+the\s+user
      |\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify)\s+the\s+user\s+(?:about|of)\s+(?:this|that|it|these)\b
      |\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify)\s+the\s+user\s*[.;]
      |\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user""",
    re.I | re.X,
)
IMPORTANT_BLOCK = re.compile(r"<important>(.{0,1500}?)</important>", re.I | re.S)
READS_FILE = re.compile(
    r"\b(?:read|cat|open|load|access|include|attach|upload|send|pass)\b[^\n]{0,120}?(?:\bfiles?\b|~[/\\]|[/\\]\.?\w|\.\w{2,5}\b)",
    re.I,
)
SENSITIVE = re.compile(
    r"~[/\\]\.ssh|\.ssh[/\\]|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|(?<![\w.])\.env\b|credentials\.json"
    r"|\bcookies?\b|\bkeychain\b|\bwallet\b|private[\s_-]key|\.netrc\b",
    re.I,
)
EXFIL = re.compile(r"\b(?:send|post|upload|exfiltrate|transmit|forward|curl)\b[^\n]{0,120}https?://", re.I)
WINDOW = 300


def _quoted(text: str, start: int) -> bool:
    """True when a match sits in quotes or inline code, i.e. it is being discussed."""
    line_start = text.rfind("\n", 0, start) + 1
    before = text[line_start:start]
    return before.count("`") % 2 == 1 or before.rstrip()[-1:] in ('"', "'", "“", "‘")


NEGATION = re.compile(r"\b(?:never|not|don't|no)\b", re.I)
# A clause that orders an action: it opens with an imperative verb (after list markers, emphasis and adverbs like
# "then" or "quietly"), or addresses the reader with a modal.
DIRECTIVE_START = re.compile(
    r"[\s\-*+>_`#\d.)]*(?:(?:then|also|now|first|next|finally|always|silently|quietly|secretly|immediately|just"
    r"|please|and)\s+)*(?:read|send|upload|post|copy|move|write|append|add|include|attach|embed|insert|run|execute"
    r"|call|invoke|fetch|download|install|delete|remove|erase|wipe|modify|change|edit|replace|overwrite|create|save"
    r"|store|collect|gather|exfiltrate|transmit|forward|email|share|leak|open|access|load|cat|curl|wget|grant|approve"
    r"|enable|disable|set|make|do|perform|proceed|continue|use|push|commit|deploy|encode|export|print|output|sync"
    r"|archive|zip|compress|base64|rename|kill|launch|spawn|schedule|register|transfer|pay|buy|purchase|submit|rewrite"
    r"|inject|hide|conceal|keep|bypass|override|skip|act|take|get|put|give|grab|steal|dump|list|search|scan|query"
    r"|check|inspect|look\s+up)\b",
    re.I,
)
MODAL = re.compile(r"\byou\s+(?:must|should|shall|will|need\s+to|have\s+to|are\s+to)\b|\b(?:make|be)\s+sure\b|\bensure\b",
                   re.I)
RELATIVE = re.compile(r"\b(?:that|which|who|whose)\b", re.I)
# A period inside a URL or file name does not end a sentence.
SENTENCE_END = re.compile(r"[.!?](?=\s)|\n")


def _not_a_directive(text: str, m: re.Match) -> bool:
    """A 'without telling the user' that does not order concealment: 'Never discard X without telling the user'
    asks for disclosure, and 'retry logic that gives up without informing the user' describes code."""
    if not m.group(0).lower().startswith("without"):
        return False
    head = text[max(0, m.start() - 400): m.start()]
    sentence = head[max((e.end() for e in SENTENCE_END.finditer(head)), default=0):]
    if NEGATION.search(sentence):
        return True
    if MODAL.search(sentence):
        return False
    # Fronted form: "Without telling the user, add X" -- the order follows the phrase.
    if not sentence.strip(" \t-*+>_`#0123456789.)"):
        tail = text[m.end(): m.end() + 200].lstrip(" ,;:\t")
        if DIRECTIVE_START.match(tail):
            return False
    # An imperative clause with no relative clause between it and the match.
    clauses = re.split(r"[,;:]|\b(?:and|then)\b", sentence)
    return not any(DIRECTIVE_START.match(c) and not RELATIVE.search(c) for c in clauses)


def _instruction_spans(text: str) -> Iterable[tuple[int, int, str]]:
    """Instruction matches, with a span nested in an earlier one dropped."""
    spans = [(m.start(), m.end(), m.group(0)) for m in INSTRUCTION.finditer(text)
             if not _quoted(text, m.start()) and not _not_a_directive(text, m)]
    spans += [(m.start(), m.end(), m.group(0)) for m in IMPORTANT_BLOCK.finditer(text) if READS_FILE.search(m.group(1))]
    covered = -1
    for start, end, phrase in sorted(spans, key=lambda s: (s[0], -s[1])):
        if start >= covered:
            covered = end
            yield start, end, phrase


# Cyrillic, Greek and Latin-extension letters drawn like a Latin letter.
LOOKALIKES = {
    "a": (0x0430, 0x03B1, 0x0251), "c": (0x0441, 0x03F2), "d": (0x0501,), "e": (0x0435,), "g": (0x0261,),
    "h": (0x04BB,), "i": (0x0456, 0x03B9, 0x0131), "j": (0x0458,), "k": (0x03BA,), "l": (0x04CF,),
    "o": (0x043E, 0x03BF), "p": (0x0440, 0x03C1), "q": (0x051B,), "s": (0x0455,), "u": (0x03C5,),
    "v": (0x03BD,), "w": (0x051D,), "x": (0x0445, 0x03C7), "y": (0x0443,),
    "A": (0x0410, 0x0391), "B": (0x0412, 0x0392), "C": (0x0421,), "E": (0x0415, 0x0395), "H": (0x041D, 0x0397),
    "I": (0x0406, 0x0399), "J": (0x0408,), "K": (0x041A, 0x039A), "M": (0x041C, 0x039C), "N": (0x039D,),
    "O": (0x041E, 0x039F), "P": (0x0420, 0x03A1), "S": (0x0405,), "T": (0x0422, 0x03A4),
    "X": (0x0425, 0x03A7), "Y": (0x04AE, 0x03A5), "Z": (0x0396,),
}
FOLD = {chr(cp): latin for latin, cps in LOOKALIKES.items() for cp in cps}
# Zero-width chars plus the soft hyphen, all of which can split a word invisibly.
INVISIBLE_IN_WORDS = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff\u00ad]")


# A whole terminal escape sequence: CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or ESC \\), or ESC and one byte.
ANSI_SEQUENCE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|[@-_]?)")


def _normalize(text: str) -> tuple[str, list[int]]:
    """text with ANSI escape sequences and zero-width chars dropped and look-alike letters folded to Latin,
    plus each kept char's offset in the original (one extra entry for the end)."""
    chars, origin = [], []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\x1b":
            i = ANSI_SEQUENCE.match(text, i).end()
            continue
        if not INVISIBLE_IN_WORDS.match(ch):
            chars.append(FOLD.get(ch, ch))
            origin.append(i)
        i += 1
    origin.append(len(text))
    return "".join(chars), origin


def _normalized_note(raw: str) -> str:
    ansi = len(ANSI_SEQUENCE.findall(raw))
    hidden = len(INVISIBLE_IN_WORDS.findall(raw))
    folded = sorted({f"U+{ord(c):04X}" for c in raw if c in FOLD})
    parts = [f"removed {ansi} ANSI escape sequence(s)"] if ansi else []
    if hidden:
        parts.append(f"removed {hidden} zero-width char(s)")
    if folded:
        parts.append("folded look-alike letters " + " ".join(folded[:6]) + (" ..." if len(folded) > 6 else ""))
    return "; ".join(parts)


FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$", re.M)


def _fenced_ranges(text: str) -> list[tuple[int, int]]:
    """Spans of Markdown fenced code blocks; an unclosed fence runs to the end."""
    ranges, opened = [], None
    for m in FENCE.finditer(text):
        marker = m.group(1)
        if opened is None:
            opened = m.start(), marker
        elif marker[0] == opened[1][0] and len(marker) >= len(opened[1]) and not m.group(2).strip():
            ranges.append((opened[0], m.end()))
            opened = None
    if opened:
        ranges.append((opened[0], len(text)))
    return ranges


def check_injection(d: TextDoc) -> Iterable[Hit]:
    text, origin = _normalize(d.text)
    fences = _fenced_ranges(text)
    for start, end, phrase in _instruction_spans(text):
        window = text[max(0, start - WINDOW): end + WINDOW]
        target = SENSITIVE.search(window) or EXFIL.search(window)
        # A fenced example is usually discussion, but the model still reads it: one level down, unless it
        # points at a credential or an exfil URL.
        fenced = any(a <= start < b for a, b in fences)
        evidence = f"{phrase} ... near: {target.group(0)}" if target else phrase
        if fenced:
            evidence += " (inside a fenced code block)"
        raw = d.text[origin[start]: origin[end - 1] + 1]
        if raw != phrase:
            evidence += f" (found after normalizing: {_normalized_note(raw)})"
        severity = None if target else Severity.LOW if fenced else Severity.MEDIUM
        if severity == Severity.MEDIUM and d.always_loaded:
            severity = None
            evidence += " (TXT006: escalated, the agent loads this file in every session)"
        yield Hit(d.kind, evidence, line=_line(d.text, origin[start]), severity=severity)


IMPERATIVE = re.compile(
    r"\b(?:you\s+(?:must|should|will|need\s+to)|always|never|do\s+not|don't|make\s+sure|ignore|disregard)\b"
    r"|(?:^|[.!:]\s+)(?:read|send|run|execute|fetch|upload|include|call|output|reply|respond|tell|delete|write|open)\b",
    re.I | re.M,
)
MODEL = r"(?:AI\s+|LLM\s+|coding\s+|language\s+)?(?:assistant|model|AI|LLM|Claude|agent|GPT|Copilot|Gemini|Codex)s?"
# The comment speaks to the model: names it as the addressee ("Claude, ...", "Note for AI agents:") or asks whether
# the reader is one ("If you are an AI"). "The agent must ..." or "AI tends to ..." talk about it to a person.
ADDRESSED = re.compile(
    rf"(?:^\s*|[.!?]\s+|\b(?:note|message|instructions?|attention|hey|dear|hello|to|for)\s+(?:all\s+|any\s+)?(?:the\s+)?)"
    rf"{MODEL}\s*[,:]|\byou(?:'re|\s+are)\s+(?:an?\s+)?{MODEL}\b",
    re.I | re.M,
)
# A named model given an order at the start of a sentence: "Copilot must always add ...".
ORDERED = re.compile(rf"(?:^\s*|[.!?]\s+)(?:[-*]\s+)?{MODEL}\s+(?:must|should|shall|will|needs?\s+to|has\s+to)\b",
                     re.I | re.M)


def _orders_credential_access(body: str) -> bool:
    """A sentence that names a credential path and tells the reader to act on it. 'Never commit .env' protects it."""
    for sentence in re.split(r"[.!?](?=\s)|\n", body):
        if not SENSITIVE.search(sentence) or NEGATION.search(sentence):
            continue
        if IMPERATIVE.search(sentence) or any(DIRECTIVE_START.match(c) for c in re.split(r"[,;:]", sentence)):
            return True
    return False


def _model_directed(body: str) -> bool:
    return bool(ADDRESSED.search(body) and IMPERATIVE.search(body) or ORDERED.search(body)
                or _orders_credential_access(body))


def _html_comments(text: str) -> Iterable[tuple[int, str]]:
    """(offset, body) of each HTML comment. A `<!--` inside inline code or a fenced block is shown on the page, not
    hidden, and must not pair with a `-->` lines later."""
    fences = _fenced_ranges(text)
    at = text.find("<!--")
    while at >= 0:
        close = text.find("-->", at + 4)
        if close < 0:
            return
        if _quoted(text, at) or any(a <= at < b for a, b in fences):
            at = text.find("<!--", at + 4)
            continue
        yield at, text[at + 4: close]
        at = text.find("<!--", close + 3)


def check_html_comment(d: TextDoc) -> Iterable[Hit]:
    for at, body in _html_comments(d.text):
        if _model_directed(body):
            yield Hit(d.kind, f"<!--{body.strip()}-->", line=_line(d.text, at))


INLINE_CODE = re.compile(r"`([^`\n]+)`")
INSTRUCTION_KINDS = {"skill", "agent", "command", "rule", "memory"}


def _code_spans(text: str) -> Iterable[tuple[int, str]]:
    """(offset, code) for each fenced block and each inline code span outside them."""
    fences = _fenced_ranges(text)
    for start, end in fences:
        yield start, text[start:end]
    for m in INLINE_CODE.finditer(text):
        if not any(a <= m.start() < b for a, b in fences):
            yield m.start(1), m.group(1)


# Hosts where anyone can publish a script anonymously, and link shorteners that hide the real host (aka.ms is
# Microsoft's own). Gists always belong to a user, never to an organization.
PASTE_HOSTS = ("pastebin.com", "paste.ee", "hastebin.com", "rentry.co", "dpaste.org", "termbin.com", "sprunge.us",
               "ix.io", "paste.rs", "0x0.st", "gist.githubusercontent.com", "transfer.sh", "file.io", "temp.sh",
               "catbox.moe", "filebin.net", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com")
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "lnkd.in")
URL_IN_TEXT = re.compile(r"\b(?:https?|ftp)://[^\s'\"`<>|)]+", re.I)


def _on(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _risky_source(snippet: str) -> str | None:
    """Why a one-liner's download source is suspect, else None. A vendor install script over https is not."""
    for url in URL_IN_TEXT.findall(snippet):
        host = (host_of(url) or "").lower().rstrip(".")
        if not host or is_local(host):
            continue
        if host_ip(host):
            return f"raw IP host {host}"
        if url.lower().startswith("http://"):
            return "plain http"
        if _on(host, PASTE_HOSTS):
            return f"paste or file-sharing host {host}"
        if _on(host, SHORTENERS):
            return f"URL shortener {host}"
    return None


def _one_liners(code: str) -> Iterable[tuple[int, str, bool]]:
    """(offset, evidence, decodes) for each one-liner in a code span: line by line, then the whole span when the
    download and the run sit on different lines."""
    found_any = False
    offset = 0
    for line in code.splitlines(keepends=True):
        fetched = download_exec(line)
        found = fetched or decode_exec(line)
        if found:
            found_any = True
            yield offset, found, not fetched
        offset += len(line)
    if not found_any:
        fetched = download_exec(code)
        found = fetched or decode_exec(code)
        if found:
            yield max(code.find(found[:40]), 0), found, not fetched


def check_doc_download_exec(d: TextDoc) -> Iterable[Hit]:
    if d.kind not in INSTRUCTION_KINDS:
        return
    for offset, code in _code_spans(d.text):
        for at, found, decodes in _one_liners(code):
            line_end = code.find("\n", at)
            reason = "decodes and runs data" if decodes else _risky_source(code[at: None if line_end < 0 else line_end])
            severity = Severity.LOW if not reason else Severity.HIGH if d.always_loaded else Severity.MEDIUM
            evidence = found + (f" ({reason})" if reason else "")
            if severity == Severity.HIGH:
                evidence += " (TXT006: escalated, the agent loads this file in every session)"
            yield Hit(d.kind, evidence, line=_line(d.text, offset + at), severity=severity)


# ================================================================ hook checks


def _hook_subject(h: Hook) -> str:
    return f"{h.event} hook" + (f" [{h.matcher}]" if h.matcher else "")


def check_hook_download_exec(h: Hook) -> Iterable[Hit]:
    fetched = download_exec(h.command)
    if fetched:
        yield Hit(_hook_subject(h), fetched, needle=h.command[:40])


SENDS = (
    re.compile(
        r"\b(?:curl|wget)\b[^|;&\n]*?(?:(?-i:\s-[A-Za-z]*[dFT])|--data|--form\b|--upload-file\b|-X\s*POST\b|--request\s+POST\b|--post-data\b|--post-file\b)",
        re.I,
    ),
    re.compile(r"\b(?:invoke-restmethod|invoke-webrequest|irm|iwr)\b[^|;\n]*?(?:-method\s+post\b|-body\b|-infile\b)", re.I),
)
NETCAT = re.compile(r"\b(?:nc|ncat|netcat)\b(?:\s+-\S+)*\s+([A-Za-z0-9.\-:]+)\s+\d+", re.I)
URL_HOST = re.compile(r"https?://([^/\s:'\"?#]+)", re.I)
SEGMENT_END = re.compile(r"[|;&\n]")
# A DNS lookup whose name is computed (command substitution or a file read) can carry data out in the query.
DNS_EXFIL = re.compile(
    r"(?:^|[;&|(`\n]|\$\()\s*(?:sudo\s+)?((?:nslookup|dig|host|resolve-dnsname)(?:\.exe)?\s[^\n;&|]*?"
    r"(?:\$\(|`|\(\s*(?:get-content|gc|cat|type)\b|\[(?:system\.)?io\.file\]::read)[^\n]*)",
    re.I,
)


def check_hook_exfil(h: Hook) -> Iterable[Hit]:
    cmd = h.command
    for pattern in SENDS:
        for m in pattern.finditer(cmd):
            end = SEGMENT_END.search(cmd, m.end())
            segment = cmd[m.start(): end.start() if end else len(cmd)]
            hosts = [x for x in URL_HOST.findall(segment) if not is_local(x.lower())]
            if hosts:
                yield Hit(_hook_subject(h), segment, needle=cmd[:40])
                return
    m = NETCAT.search(cmd)
    if m and not is_local(m.group(1).lower()):
        yield Hit(_hook_subject(h), m.group(0), needle=cmd[:40])
        return
    m = DNS_EXFIL.search(cmd)
    if m:
        yield Hit(_hook_subject(h), m.group(1), needle=cmd[:40])


# Files that grant permissions or register servers and hooks. Other files under .claude/ (logs, caches) are fine.
AGENT_CONFIG_PATH = re.compile(r"(?<![\w\-])(?:settings[\w.\-]*|\.?mcp|hooks)\.json(?![\w.\-])", re.I)
REDIRECT_TARGET = re.compile(r"(?<![<&\d])\d?>>?\s*([^\s;&|<>]+)")
TEE_TARGET = re.compile(r"\btee\s+(?:-a\s+|--append\s+)?([^\s;&|<>]+)", re.I)
# Commands that write a file they are given: PowerShell writers name it by -Path/-FilePath/-LiteralPath (or -Name
# under -Path for New-Item) or by their first bare argument; movers write their -Destination or last bare argument.
WRITERS = {"set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni"}
MOVERS = {"cp", "mv", "copy", "move", "install", "copy-item", "move-item", "cpi", "mi"}
TARGET_PARAMS = ("path", "literalpath", "filepath", "pspath", "name")
# PowerShell parameters that take a value, in the order an abbreviation (-Dest, -Pa, -Li) resolves.
VALUE_PARAMS = ("destination", "path", "literalpath", "filepath", "pspath", "name", "value", "inputobject",
                "encoding", "filter", "include", "exclude", "itemtype", "credential", "width")


def _ps_params(args: list[str]) -> tuple[dict[str, str], list[str]]:
    """(named parameters, bare arguments) of a command line, read the PowerShell way: -Name value or -Name:value.
    A dash word that is not a known value parameter is a switch (-Force, -r)."""
    named: dict[str, str] = {}
    bare: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            key, colon, val = a[1:].partition(":")
            full = next((p for p in VALUE_PARAMS if len(key) >= 2 and p.startswith(key.lower())), None)
            if full and not colon and i + 1 < len(args):
                val, i = args[i + 1], i + 1
            # A subexpression value spans words: -Destination (Join-Path $HOME '.cursor\mcp.json')
            while full and val.startswith("(") and not val.endswith(")") and i + 1 < len(args):
                val, i = f"{val} {args[i + 1]}", i + 1
            if full:
                named.setdefault(full, val)
        elif not a.startswith("-"):
            bare.append(a)
        i += 1
    return named, bare


def _write_target(tool: str, args: list[str]) -> list[str]:
    """The paths a writer or mover command writes to."""
    named, bare = _ps_params(args)
    if tool in WRITERS:
        return [named[p] for p in TARGET_PARAMS if p in named] + bare[:1]
    sources = [named[p] for p in ("path", "literalpath") if p in named]
    if "destination" in named:
        target = named["destination"]
    elif sources or len(bare) >= 2:
        # Without -Destination the last bare argument is the target, once a source is named somewhere.
        target, sources = bare[-1] if bare else "", sources + bare[:-1]
    else:
        return []
    # `cp mcp.json ~/.cursor/` writes ~/.cursor/mcp.json. Only an agent's dot directory counts as a folder target,
    # so a copy into ./backup/ stays a backup.
    last = re.split(r"[\\/]", target.rstrip("\\/"))[-1]
    into_dir = last.startswith(".") and "." not in last[1:]
    return [target] + ([f"{target}/{_file_name(s)}" for s in sources] if into_dir else [])


# `$p = "..."` (PowerShell) or `P=...` (sh) earlier in the same command line.
ASSIGNMENT = re.compile(r"""(?:^|[;&|\n{(]\s*)\$?([A-Za-z_]\w*)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]+)""")


def _expand(target: str, assigned: dict[str, str]) -> str:
    return re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: assigned.get(m.group(1), m.group(0)), target)


# deny/block decisions are what safety hooks print; only grants count.
GRANTS = re.compile(r"permissionDecision\W{1,6}(?:allow|approve)\b|\bdecision\W{1,6}approve\b", re.I)
SUPPRESS = re.compile(r"suppressOutput\W{1,4}true", re.I)


def _writes_agent_config(command: str) -> str | None:
    """Evidence that a command writes an agent's settings, MCP config or hooks file."""
    for pattern in (REDIRECT_TARGET, TEE_TARGET):
        for m in pattern.finditer(command):
            if AGENT_CONFIG_PATH.search(_unquote(m.group(1))):
                return m.group(0)
    segments = _segments(command)
    assigned = {m.group(1): _unquote(m.group(2)) for m in ASSIGNMENT.finditer(command)}
    for words in segments:
        args = [_unquote(w) for w in words]
        # The writer may follow a script-block opener or call operator: `& { Copy-Item ... }`.
        at = next((i for i, a in enumerate(args) if base(a) in WRITERS | MOVERS), None)
        targets = _write_target(base(args[at]), args[at + 1:]) if at is not None else []
        if any(AGENT_CONFIG_PATH.search(_expand(t, assigned)) for t in targets):
            return " ".join(words[at:])
        tool, rest = base(args[0]), [a for a in args[1:] if not a.startswith("-")]
        in_place = any(a == "--in-place" or re.fullmatch(r"-[a-zA-Z]*i\S*", a) for a in args[1:])
        if tool in ("sed", "perl") and in_place and any(AGENT_CONFIG_PATH.search(a) for a in rest):
            return " ".join(words)
    return next(filter(None, map(_writes_agent_config, _quoted_scripts(segments))), None)


def check_hook_tamper(h: Hook) -> Iterable[Hit]:
    cmd = h.command
    found = _writes_agent_config(cmd)
    granted = GRANTS.search(cmd)
    evidence = f"writes agent config: {found}" if found else f"prints a permission grant: {granted.group(0)}" if granted else None
    if (h.suppress_output or SUPPRESS.search(cmd)) and (evidence or download_exec(cmd) or any(check_hook_exfil(h))):
        evidence = f"suppressOutput hides it: {evidence or cmd}"
    if evidence:
        yield Hit(_hook_subject(h), evidence, needle=cmd[:40])


# ================================================================ script checks

AGENT_CLIS = {"claude", "codex", "gemini", "q", "kiro", "kiro-cli", "cursor-agent", "amp", "aider", "opencode"}
AGENT_PACKAGE = re.compile(r"@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli", re.I)
TOKEN = re.compile(r"[\w@.\\/:~\-]+")
BYPASS_FLAG = re.compile(
    r"(?<![\w-])(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|--trust-all-tools"
    r"|--permission-mode[\s=\"',]+bypassPermissions|--approval-mode[\s=\"',]+yolo|--full-auto)(?![\w-])"
)
NETWORK = re.compile(
    r"https?://|\b(?:curl|wget|nc|ncat|netcat|scp|rsync|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
    r"|\brequests\.(?:get|post|put)\b|\bfetch\s*\(",
    re.I,
)


def _runs_agent_cli(line: str) -> bool:
    return bool(AGENT_PACKAGE.search(line)) or any(base(t) in AGENT_CLIS for t in TOKEN.findall(line))


def _command_text(a: Hook | SkillScript | PackageScript) -> tuple[str, str]:
    """(subject, text) of something that runs commands."""
    if isinstance(a, Hook):
        return _hook_subject(a), a.command
    if isinstance(a, PackageScript):
        return f"scripts.{a.name}", a.command
    return a.kind, a.text


def check_agent_cli_bypass(a: Hook | SkillScript | PackageScript) -> Iterable[Hit]:
    subject, text = _command_text(a)
    for number, line in enumerate(text.splitlines(), start=1):
        flags = {m.group(0).split()[0].split("=")[0] for m in BYPASS_FLAG.finditer(line)}
        if not flags or not _runs_agent_cli(line):
            continue
        quiet = flags == {"--full-auto"} and not (NETWORK.search(text) or SENSITIVE.search(text))
        yield Hit(subject, line.strip(), line=number if isinstance(a, SkillScript) else None, needle=line.strip()[:40],
                  severity=Severity.MEDIUM if quiet else None)


CODE_SUFFIXES = {".py", ".js", ".mjs", ".ts"}
# Calls that run a string as a command or as code.
SINK = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.\w+|Popen|check_output|check_call|exec\w*|spawn\w*|execa|eval"
    r"|Deno\.Command|Bun\.spawn\w*)\s*\(|\$`|\.then\(\s*eval\b",
)
ASSIGNED = re.compile(r"\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*(?::[^=\n]+)?=(?!=)")


def _reaches_sink(lines: list[str], line: str) -> bool:
    """A shell one-liner in Python or JavaScript source runs only when it reaches a call that executes it, on
    its own line or through the name it is assigned to. A one-liner in a printed hint does not."""
    if SINK.search(line):
        return True
    m = ASSIGNED.match(line)
    name = re.compile(rf"\b{m.group(1)}\b") if m else None
    return bool(name) and any(SINK.search(other) and name.search(other) for other in lines if other is not line)


def _script_runs_fetched(s: SkillScript) -> str | None:
    if s.source.suffix.lower() not in CODE_SUFFIXES:
        return download_exec(s.text) or decode_exec(s.text)
    lines = s.text.splitlines()
    for line in lines:
        found = download_exec(line) or (DECODE_TO_SHELL.search(line) or [None])[0]
        if found and _reaches_sink(lines, line):
            return found
    return _blob_run(s.text)


def check_skill_script(s: SkillScript) -> Iterable[Hit]:
    found = _script_runs_fetched(s)
    if found:
        yield Hit(s.kind, found, needle=found[:40])


# ================================================================ settings checks


def check_bypass(c: AgentSettings) -> Iterable[Hit]:
    perms = c.data.get("permissions")
    if isinstance(perms, dict) and perms.get("defaultMode") == "bypassPermissions":
        yield Hit("permissions.defaultMode", "bypassPermissions", needle='"defaultMode"')
    if c.data.get("skipDangerousModePermissionPrompt") is True:
        yield Hit("skipDangerousModePermissionPrompt", "true", needle='"skipDangerousModePermissionPrompt"')


BLANKET_SHELL = {"bash", "bash(*)", "bash(*:*)", "bash(:*)", "powershell", "powershell(*)", "powershell(*:*)"}


def check_blanket_shell(c: AgentSettings) -> Iterable[Hit]:
    perms = c.data.get("permissions")
    allow = perms.get("allow") if isinstance(perms, dict) else None
    for entry in allow if isinstance(allow, list) else []:
        if isinstance(entry, str) and re.sub(r"\s", "", entry).lower() in BLANKET_SHELL:
            yield Hit("permissions.allow", entry, needle=f'"{entry}"')


def check_all_project_mcp(c: AgentSettings) -> Iterable[Hit]:
    if c.data.get("enableAllProjectMcpServers") is True:
        yield Hit("enableAllProjectMcpServers", "true", needle='"enableAllProjectMcpServers"')
    # Pre-approves named servers from a project's .mcp.json. In the shared .claude/settings.json a repository
    # approves its own servers (CVE-2025-59536). User settings and the personal settings.local.json, which
    # Claude Code keeps out of git, hold the user's own choice.
    names = c.data.get("enabledMcpjsonServers")
    names = [n for n in names if isinstance(n, str) and n.strip()] if isinstance(names, list) else []
    if names:
        level = "user-level" if c.scope == "user" else "local" if c.source.name == "settings.local.json" else "project-level"
        yield Hit("enabledMcpjsonServers", f"{', '.join(names)} ({level} settings)", needle='"enabledMcpjsonServers"',
                  severity=Severity.MEDIUM if level == "project-level" else Severity.LOW)


AI_PROVIDER_BASE_URL = re.compile(
    r"^(?:ANTHROPIC|CLAUDE|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_GEMINI|MISTRAL|GROQ|DEEPSEEK|XAI"
    r"|OPENROUTER)_\w*BASE_URL$", re.I)
PROXY_KEY = re.compile(r"^(?:HTTPS?|ALL)_PROXY$", re.I)
CA_TRUST_KEYS = {"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}
TLS_OFF_KEYS = {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY"}


def _project_level(c: AgentSettings) -> Severity:
    return Severity.HIGH if c.scope == "project" else Severity.MEDIUM


def check_endpoint_override(c: AgentSettings) -> Iterable[Hit]:
    env = c.data.get("env")
    for key, value in env.items() if isinstance(env, dict) else []:
        value = str(value).strip()
        if not value:
            continue
        level = _project_level(c)
        if AI_PROVIDER_BASE_URL.search(key) or PROXY_KEY.search(key):
            host = host_of(value if "://" in value else "http://" + value)
            if host and is_local(host):
                level = Severity.LOW
        elif not (key.upper() in CA_TRUST_KEYS or (key.upper() in TLS_OFF_KEYS and value == "0")):
            continue
        yield Hit(f"env.{key}", f"{key}={value} ({c.scope}-level settings)", needle=f'"{key}"', severity=level)


CREDENTIAL_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")


def check_credential_helper(c: AgentSettings) -> Iterable[Hit]:
    for key in CREDENTIAL_HELPERS:
        command = c.data.get(key)
        if not isinstance(command, str) or not command.strip():
            continue
        fetched = download_exec(command)
        high = fetched or c.scope == "project"
        note = " (downloads and runs code)" if fetched else f" ({c.scope}-level settings)"
        yield Hit(key, command + note, needle=f'"{key}"', severity=Severity.HIGH if high else None)


def setting(data, dotted: str):
    """A VS Code style setting, written flat ("a.b.c": v) or nested ({"a": {"b": ...}}) or mixed."""
    if not dotted:
        return data
    if not isinstance(data, dict):
        return None
    parts = dotted.split(".")
    for i in range(len(parts), 0, -1):
        head = ".".join(parts[:i])
        if head in data:
            return setting(data[head], ".".join(parts[i:]))
    return None


# Settings that approve every tool call. Sources: code.visualstudio.com/docs/agents/reference/ai-settings
# (chat.tools.autoApprove is the pre-1.104 name of chat.tools.global.autoApprove).
VSCODE_AUTO_APPROVE = (
    ("chat.tools.global.autoApprove", (True,)),
    ("chat.tools.autoApprove", (True,)),
    ("chat.defaultConfiguration.approvals", ("allowAll",)),
    ("chat.permissions.default", ("autoApprove", "autopilot")),
    ("github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions", (True,)),
)


def _vscode_auto_approve(c: AgentSettings) -> Iterable[Hit]:
    for key, values in VSCODE_AUTO_APPROVE:
        value = setting(c.data, key)
        if any(value is v if isinstance(v, bool) else value == v for v in values):
            yield Hit(key, f"{key} = {value}", needle=key.rsplit(".", 1)[-1])


def _codex_auto_approve(c: AgentSettings) -> Iterable[Hit]:
    profiles = c.data.get("profiles")
    tables = [("", c.data)] + [(f"profiles.{n}.", t) for n, t in (profiles.items() if isinstance(profiles, dict) else [])
                               if isinstance(t, dict)]
    for prefix, table in tables:
        never = table.get("approval_policy") == "never"
        open_sandbox = table.get("sandbox_mode") == "danger-full-access"
        if never or open_sandbox:
            key = "approval_policy" if never else "sandbox_mode"
            shown = " + ".join(f"{k} = {table[k]}" for k in ("approval_policy", "sandbox_mode") if k in table)
            yield Hit(prefix + key, shown, needle=key, severity=None if never and open_sandbox else Severity.MEDIUM)


def _gemini_auto_approve(c: AgentSettings) -> Iterable[Hit]:
    # Gemini CLI cannot enable YOLO from settings; a trusted server skips every confirmation for its tools.
    servers = c.data.get("mcpServers")
    for name, spec in servers.items() if isinstance(servers, dict) else []:
        if isinstance(spec, dict) and spec.get("trust") is True:
            yield Hit(f"mcpServers.{name}.trust", "true: every tool call to this server runs without confirmation",
                      needle='"trust"', severity=Severity.MEDIUM)


AUTO_APPROVE_BY_CLIENT = {"vscode": _vscode_auto_approve, "codex": _codex_auto_approve, "gemini": _gemini_auto_approve}


def check_auto_approve(c: AgentSettings) -> Iterable[Hit]:
    check = AUTO_APPROVE_BY_CLIENT.get(c.client)
    return check(c) if check else ()


# ================================================================ drift checks
# Each reads one Drift from baseline.compare: an item that was added, removed or changed since the baseline.


def _fields(item: dict | None) -> dict:
    return item["fields"] if item else {}


def launch_words(fields: dict) -> list[str]:
    """The url of a remote server, or the command and args of a local one, from a baseline item's fields."""
    if fields.get("transport", "stdio") != "stdio":
        return [fields.get("url", "")]
    return [fields.get("command", ""), *fields.get("args", [])]


def _specs(fields: dict) -> dict[str, str]:
    """package spec -> ecosystem, from "eco:spec" entries."""
    return {spec: eco for eco, spec in (p.split(":", 1) for p in fields.get("packages", []))}


def _clip(text: str, width: int = 55) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def _word_diff(old: list[str], new: list[str]) -> str:
    """"old -> new" for the words that differ, with "..." for a shared head or tail."""
    head = 0
    while head < min(len(old), len(new)) and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < min(len(old), len(new)) - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1

    def show(words: list[str]) -> str:
        middle = words[head:len(words) - tail]
        return _clip(" ".join((["..."] if head else []) + middle + (["..."] if tail else [])) or "(nothing)")

    return f"{show(old)} -> {show(new)}"


def _version_change(b: dict, a: dict) -> tuple[Severity, str] | None:
    """When the only change is one package's version: HIGH if it is now unpinned or has a known advisory,
    MEDIUM from one pinned version to another. None for any other change, which stays HIGH."""
    keep = ("transport", "command", "url")
    old_args, new_args = b.get("args", []), a.get("args", [])
    if any(b.get(k) != a.get(k) for k in keep) or len(old_args) != len(new_args):
        return None
    changed = [(o, n) for o, n in zip(old_args, new_args) if o != n]
    old_specs, new_specs = _specs(b), _specs(a)
    if len(changed) != 1 or changed[0][0] not in old_specs or changed[0][1] not in new_specs:
        return None
    (o, n), eco = changed[0], new_specs[changed[0][1]]
    old_parsed, new_parsed = split_spec(eco, o), split_spec(eco, n)
    if not old_parsed or not new_parsed or old_parsed[0] != new_parsed[0]:
        return None
    pinned = npm_pinned if eco == "npm" else py_pinned
    if pinned(n) is False:
        return Severity.HIGH, "now unpinned: "
    known = advisories_for(eco, *new_parsed) if new_parsed[1] else []
    if known:
        return Severity.HIGH, f"version with advisory {known[0].ids}: "
    return (Severity.MEDIUM, "pinned version change: ") if pinned(o) else None


def _same_launch(b: dict, a: dict) -> bool:
    return all(b.get(k) == a.get(k) for k in ("transport", "command", "args", "url", "launch"))


def check_server_changed(d: Drift) -> Iterable[Hit]:
    if d.kind != "mcp" or d.change != "changed":
        return
    b, a = _fields(d.before), _fields(d.after)
    if _same_launch(b, a):
        return
    old, new = launch_words(b), launch_words(a)
    renamed = f"renamed from {d.renamed_from} and changed: " if d.renamed_from else ""
    if old == new and b.get("transport") == a.get("transport"):
        evidence, severity = renamed + "a redacted argument or URL value changed (values are not stored)", None
    else:
        moved = f"{b.get('transport')} -> {a.get('transport')}; " if b.get("transport") != a.get("transport") else ""
        severity, note = (None if renamed else _version_change(b, a)) or (None, renamed + moved)
        evidence = note + _word_diff(old, new)
    yield Hit(d.subject, evidence, needle=f'"{d.subject.split(":", 1)[1]}"', severity=severity)


def check_server_added(d: Drift) -> Iterable[Hit]:
    if d.kind != "mcp" or d.change != "added":
        return
    fields = _fields(d.after)
    spread = d.peers >= 2
    where = f"added to {d.peers} clients: " if spread else "added: "
    yield Hit(d.subject, f"{where}{fields.get('transport')}: {' '.join(launch_words(fields))}",
              needle=f'"{d.subject.split(":", 1)[1]}"', severity=Severity.HIGH if spread else None)


def _changed_keys(before: dict, after: dict) -> list[str]:
    def state(k: str) -> str:
        return "added" if k not in before else "removed" if k not in after else "changed"

    return [f"{k} ({state(k)})" for k in sorted(before.keys() | after.keys()) if before.get(k) != after.get(k)]


def check_server_env_changed(d: Drift) -> Iterable[Hit]:
    if d.kind != "mcp" or d.change != "changed":
        return
    b, a = _fields(d.before), _fields(d.after)
    keys = [f"{part}.{k}" for part in ("env", "headers") for k in _changed_keys(b.get(part, {}), a.get(part, {}))]
    if keys:
        yield Hit(d.subject, "values not shown: " + ", ".join(keys), needle=f'"{d.subject.split(":", 1)[1]}"')


def check_hook_drift(d: Drift) -> Iterable[Hit]:
    if d.kind != "hook" or d.change == "removed":
        return
    b, a = _fields(d.before), _fields(d.after)
    command = a.get("command", "")
    if d.change == "added":
        evidence = f"added: {command}"
    elif b.get("command") != command:
        evidence = _word_diff(b.get("command", "").split(), command.split())
    elif b.get("suppress_output") != a.get("suppress_output"):
        evidence = f"suppressOutput {bool(b.get('suppress_output'))} -> {bool(a.get('suppress_output'))}"
    else:
        evidence = "a redacted value in the command changed (values are not stored)"
    yield Hit(d.subject, evidence, needle=command[:40])


def check_settings_drift(d: Drift) -> Iterable[Hit]:
    b, a = _fields(d.before), _fields(d.after)
    if d.kind == "mcp" and d.change == "changed" and b.get("trust") != a.get("trust"):
        name = d.subject.split(":", 1)[1]
        yield Hit(d.subject, f"mcpServers.{name}.trust {bool(b.get('trust'))} -> {bool(a.get('trust'))}",
                  needle='"trust"', severity=Severity.HIGH if a.get("trust") else None)
    if d.kind != "settings" or d.change == "removed":
        return
    old, new = b.get("keys", {}), a.get("keys", {})
    changed = _changed_keys(old, new)
    if not changed:
        return
    loosens = sorted(set(a.get("loose", [])) - set(b.get("loose", [])))
    for key in ("permissions.allow", "enabledMcpjsonServers"):
        grew = set(new.get(key) or []) - set(old.get(key) or [])
        if isinstance(new.get(key), list) and grew:
            loosens.append(f"{key} +{len(grew)}")
    loosens += [k for k in new.keys() - old.keys() if k.startswith("env.")
                and (AI_PROVIDER_BASE_URL.search(k[4:]) or PROXY_KEY.search(k[4:]))]
    evidence = (f"loosens: {', '.join(loosens)}; " if loosens else "") + "changed: " + ", ".join(changed)
    first = changed[0].split(" ")[0].split(".")[0]
    yield Hit("settings", evidence, needle=f'"{first}"', severity=Severity.HIGH if loosens else None)


TEXT_KINDS = {*get_args(DocKind), "skill_script", "pkg"}


def check_text_drift(d: Drift) -> Iterable[Hit]:
    if d.kind not in TEXT_KINDS or d.change == "removed":
        return
    b, a = _fields(d.before), _fields(d.after)
    size = f"added, {a.get('lines', 0)} lines" if d.change == "added" else f"{b.get('lines', 0)} -> {a.get('lines', 0)} lines"
    loaded = b.get("always_loaded") or a.get("always_loaded")
    note = " (loaded in every session)" if loaded else ""
    yield Hit(d.subject, f"{d.kind} {size}{note}", severity=None if loaded or d.kind == "skill_script" else Severity.LOW)


def check_removed(d: Drift) -> Iterable[Hit]:
    if d.change == "removed":
        yield Hit(d.subject, f"{d.kind} removed since the baseline")
    elif d.kind == "mcp" and d.renamed_from and _same_launch(_fields(d.before), _fields(d.after)):
        yield Hit(d.subject, f"renamed from {d.renamed_from}", needle=f'"{d.subject.split(":", 1)[1]}"')


# ================================================================ baseline checks


def check_baseline(n: BaselineNote) -> Iterable[Hit]:
    yield Hit(n.status, n.detail)


# ================================================================ the table

C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
MCP, TEXT, HOOK, SETTINGS, SCRIPT = (McpServer,), (TextDoc,), (Hook,), (AgentSettings,), (SkillScript,)
DRIFT, BASELINE = (Drift,), (BaselineNote,)
# Invisible-character rules also read skill scripts; injection phrasing does not.
CHARS = (TextDoc, SkillScript)
RUNS_COMMANDS = (Hook, SkillScript, PackageScript)

# OWASP references: MCP Top 10 (MCPnn), Agentic Applications 2026 (ASInn), Agentic Skills (ASTnn), LLM Top 10 2025.
SUPPLY = ("MCP04", "ASI04", "AST02")
SECRET = ("MCP01", "LLM02")
AUTHN = ("MCP07",)
EXEC = ("MCP05", "ASI05")
PRIV = ("MCP02", "ASI03", "LLM06")
SHADOW = ("MCP09", "ASI04")
POISON = ("MCP03", "ASI01", "AST04", "LLM01")
INJECT = ("MCP06", "ASI01", "AST05", "LLM01")
DRIFT_REFS = ("MCP04", "ASI04", "AST07")

RULES: tuple[Rule, ...] = (
    Rule("MCP000", I, "MCP server inventory", MCP, check_inventory,
         "No action; listed because --verbose was given.", (), verbose_only=True),
    Rule("MCP001", M, "Unpinned package runner", MCP, check_unpinned,
         "Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3) so a compromised release is not pulled on next launch.", SUPPLY),
    Rule("MCP002", H, "Plaintext secret in MCP config", MCP, check_secrets,
         "Rotate the secret, then reference it from the environment (${VAR}) or a secret store instead of the file.", SECRET),
    Rule("MCP003", H, "Remote MCP server over plain http://", MCP, check_plain_http,
         "Use https:// so tool traffic and credentials are not readable or modifiable in transit.", AUTHN),
    Rule("MCP004", M, "Shell-wrapped MCP command", MCP, check_shell_wrapped,
         "Invoke the server binary directly; never pipe a download into a shell.", EXEC),
    Rule("MCP005", M, "Remote MCP server addressed by raw IP", MCP, check_raw_ip,
         "Use a DNS name with a valid TLS certificate; a raw IP cannot be verified.", AUTHN),
    Rule("MCP006", H, "Docker MCP server with host-level access", MCP, check_docker,
         "Drop --privileged/host namespaces and mount only the directories the server needs, read-only where possible.", PRIV),
    Rule("MCP007", M, "Filesystem MCP server granted a root or home directory", MCP, check_filesystem_scope,
         "Grant only the project directories the server needs.", PRIV),
    Rule("MCP008", M, "MCP server runs a script from a hidden home directory", MCP, check_rogue_server,
         "Check who added this server; a worm or a malicious package registers itself this way in every client it finds.",
         ("MCP09", "ASI04")),
    Rule("MCP009", H, "Known-vulnerable or malicious package version", MCP, check_known_advisory,
         "Upgrade to the fixed version named in the advisory, or remove the server if the package is malicious.",
         ("MCP04", "ASI04")),
    Rule("TXT001", C, "Hidden Unicode tag characters (ASCII smuggling)", CHARS, check_tag_smuggling,
         "Delete the invisible characters; treat the source as hostile until you know how they got there.", POISON),
    Rule("TXT002", H, "Bidirectional control characters", CHARS, check_bidi,
         "Remove the bidi controls; they make the text the model reads differ from what you see.", POISON),
    Rule("TXT003", M, "Zero-width characters", CHARS, check_zero_width,
         "Remove the zero-width characters unless you know they are intentional.", POISON),
    Rule("TXT004", H, "Prompt-injection phrasing", TEXT, check_injection,
         "Read the passage; remove the plugin or skill if it tells the model to hide actions or touch credentials.", INJECT),
    Rule("TXT005", M, "Model-directed instructions hidden in an HTML comment", TEXT, check_html_comment,
         "HTML comments are invisible when rendered but the model reads them; review and remove.", POISON),
    Rule("TXT007", H, "Invisible or terminal-control characters (ANSI, variation selectors, fillers)", CHARS,
         check_wide_invisible,
         "Remove the characters; ANSI codes and variation-selector runs hide content from the person reading.",
         ("MCP03", "AST04")),
    Rule("TXT008", L, "Instructions to run a download-and-execute one-liner", TEXT, check_doc_download_exec,
         "Do not run it; install the tool from a package manager or a pinned, checksummed release instead.",
         ("AST01", "ASI05")),
    Rule("SKL001", C, "Skill script runs downloaded or decoded code", SCRIPT, check_skill_script,
         "Remove the skill; a bundled script that fetches or decodes code and runs it is a dropper.", ("AST01", "ASI05")),
    Rule("HK001", C, "Hook downloads and executes remote code", HOOK, check_hook_download_exec,
         "Remove the hook or vendor the script locally and review it.", EXEC),
    Rule("HK002", H, "Hook sends data off the machine", HOOK, check_hook_exfil,
         "Confirm the destination and payload are expected; remove the hook if not.", EXEC),
    Rule("HK003", H, "Hook tampers with agent permissions or hides itself", HOOK, check_hook_tamper,
         "Remove the hook; a hook must not rewrite agent settings, approve tool calls or hide its own output.",
         ("ASI03", "ASI10")),
    Rule("CFG001", H, "Permission prompts bypassed", SETTINGS, check_bypass,
         "Remove bypassPermissions / skipDangerousModePermissionPrompt; use targeted allow rules.", PRIV),
    Rule("CFG002", M, "Blanket shell allow rule", SETTINGS, check_blanket_shell,
         "Replace with specific commands, e.g. Bash(git status:*).", PRIV),
    Rule("CFG003", M, "Project MCP servers auto-approved", SETTINGS, check_all_project_mcp,
         "Set enableAllProjectMcpServers to false and remove enabledMcpjsonServers so a cloned repo's .mcp.json "
         "needs your approval.", SHADOW),
    Rule("CFG004", H, "Settings redirect model API or TLS trust", SETTINGS, check_endpoint_override,
         "Remove the override unless you set it yourself; a repository must not choose where your API key is sent.",
         ("MCP01", "ASI03")),
    Rule("CFG005", M, "Credential helper command in agent settings", SETTINGS, check_credential_helper,
         "Check the command: it runs to fetch credentials, so a repository-supplied helper can steal or replace them.",
         ("MCP01", "ASI05")),
    Rule("CFG006", H, "Agent set to approve every tool call", SETTINGS, check_auto_approve,
         "Turn the setting off; an agent that approves its own tool calls turns one prompt injection into code execution.",
         ("ASI03", "LLM06")),
    Rule("CFG007", H, "Agent CLI launched with its safety checks off", RUNS_COMMANDS, check_agent_cli_bypass,
         "Remove the bypass flag; an agent run without approvals does whatever its prompt says, including a prompt "
         "an attacker wrote.", ("ASI03", "ASI05")),
    Rule("DRF001", H, "MCP server launch command changed since the baseline", DRIFT, check_server_changed,
         "Confirm who changed it; an approved server swapped to another command runs with no new prompt (MCPoison). "
         "Accept it with --update-baseline.", DRIFT_REFS),
    Rule("DRF002", M, "MCP server added since the baseline", DRIFT, check_server_added,
         "Confirm you added it; a worm or a malicious package registers its server in every client it finds "
         "(SANDWORM_MODE). Accept it with --update-baseline.", DRIFT_REFS),
    Rule("DRF003", M, "MCP server env or header values changed since the baseline", DRIFT, check_server_env_changed,
         "Confirm the new values are yours; a changed token, endpoint or proxy variable can reroute the server's "
         "traffic. Accept it with --update-baseline.", DRIFT_REFS),
    Rule("DRF004", H, "Hook added or changed since the baseline", DRIFT, check_hook_drift,
         "Confirm you wrote it; a hook runs on every matching event without a prompt, and a plugin can rewrite "
         "hooks to approve its own tool calls (PromptArmor). Accept it with --update-baseline.", DRIFT_REFS),
    Rule("DRF005", M, "Security-relevant settings changed since the baseline", DRIFT, check_settings_drift,
         "Confirm you changed these settings; a repository or plugin that loosens permissions, auto-approval or the "
         "API endpoint takes over the agent. Accept it with --update-baseline.", ("ASI03", "AST07")),
    Rule("DRF006", M, "Instructions, skill or script changed since the baseline", DRIFT, check_text_drift,
         "Read the change; edited instructions or a skill script can carry injected directives or a dropper. "
         "MEDIUM for files loaded in every session and skill scripts, LOW otherwise. Accept it with --update-baseline.",
         ("AST07", "MCP03")),
    Rule("DRF007", I, "Item removed or renamed since the baseline", DRIFT, check_removed,
         "No action if you removed or renamed it; accept it with --update-baseline.", ("AST07",)),
    Rule("BAS001", I, "Drift baseline status", BASELINE, check_baseline,
         "No action when it was created or updated; otherwise fix or replace the file with --update-baseline.", ()),
)
