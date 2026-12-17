# dotagent-scan

A local, read-only scanner for the security posture of your AI-agent setup. It reads MCP server configs, plugin skills and their bundled scripts, agent, command and rules files, hooks, and the settings of Claude Code, Codex CLI, Gemini CLI and VS Code. It reports risks you can act on: hidden prompt injection, ASCII smuggling and other invisible characters, plaintext secrets, unpinned or known-vulnerable packages, hooks that download code, send data out or rewrite permissions, settings that redirect your API traffic or approve every tool call, and skill scripts that fetch and run code.

It never runs a server, never executes a command it finds, and never makes a network request. Your configs and skills stay on your machine. It uses only the Python standard library, because a supply-chain scanner should not pull packages itself.

## Install

Python 3.11 or newer (for the standard-library TOML parser). No dependencies.

```
pip install git+https://github.com/CantCatchMe0/dotagent-scan
```

Or clone the repo and run it in place with `python -m dotagent_scan`.

## Run

```
dotagent-scan                         # scan the default home locations
dotagent-scan --path C:\code\repo     # scan a project tree, e.g. before trusting a cloned repo
dotagent-scan --path DIR --include-home --json
dotagent-scan --baseline ~/agent-baseline.json   # also report what changed since the last accepted state
```

The exit code is 1 when any finding is at or above `--fail-on` (default `high`), so it can gate CI.

| Option | Meaning |
| --- | --- |
| `--path DIR` | Scan a directory tree. Repeatable. Home locations are skipped unless `--include-home` is also given. |
| `--include-home` | Also scan the home locations when `--path` is given. |
| `--json` | Print findings and a summary as JSON. |
| `--min-severity LEVEL` | Hide findings below LEVEL. Default `info`. The summary still counts everything. |
| `--fail-on LEVEL` | Exit 1 if any finding is at or above LEVEL. Default `high`. |
| `--sarif FILE` | Also write the shown findings as SARIF 2.1.0 to FILE, with paths relative to the working directory. |
| `--baseline FILE` | Report changes since the snapshot in FILE (DRF rules). Creates FILE when it does not exist. See [Drift detection](#drift-detection). |
| `--update-baseline` | Rewrite the `--baseline` FILE with the current state, accepting the changes. Findings are still printed. |
| `--verbose` | Also list every MCP server found (rule MCP000). |

Levels are `critical`, `high`, `medium`, `low`, `info`. Output is colored only when stdout is a terminal and `NO_COLOR` is unset. Secrets are shown as their first four characters and length. Invisible characters are printed as `\uXXXX` escapes.

## Use in GitHub Actions

The repo is a composite action. It scans the checkout, uploads the SARIF log to GitHub Code Scanning, and fails the job when a finding is at or above `fail-on`.

```yaml
name: agent-config-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # needed by the SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: CantCatchMe0/dotagent-scan@main
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory to scan, relative to the workspace. |
| `fail-on` | `high` | Fail the step if any finding is at or above this level. |
| `sarif-file` | `dotagent-scan.sarif` | Where to write the SARIF log. |
| `upload` | `true` | Upload the log with `github/codeql-action/upload-sarif`. Set `false` to only write the file, for example on pull requests from forks, whose token cannot write security events. |
| `baseline` | empty | Path to a committed baseline file, relative to the workspace. Empty turns drift detection off. The action never writes it: commit one made with `--baseline` locally. |

Findings appear under Security, Code scanning, ranked by severity: critical and high are errors, medium is a warning, low and info are notes. The SARIF log holds the same redacted evidence as the text output. The action uses `actions/setup-python@v5` and `github/codeql-action/upload-sarif@v3` by major tag. To pin everything by commit SHA, reference this action by SHA and fork it to pin its inner actions the same way.

## What it reads

Home locations (missing files are skipped):

- Claude Code: `~/.claude.json` (`mcpServers` and `projects.*.mcpServers`), `~/.claude/settings.json` and `~/.claude/settings.local.json` (settings, hooks, and any `mcpServers`), `~/.claude/CLAUDE.md`, markdown under `~/.claude/{agents,commands,rules,skills}`, memory files under `~/.claude/projects/*/memory`, and installed plugins under `~/.claude/plugins/cache` (MCP configs, `hooks/hooks.json`, skills, agents, commands, rules).
- Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`, or `~/Library/Application Support/Claude/` on macOS.
- Cursor: `~/.cursor/mcp.json`, `~/.cursor/hooks.json`.
- VS Code: `%APPDATA%\Code\User\mcp.json` (`servers`) and `settings.json` (`mcp.servers`). Comments and trailing commas are accepted.
- VS Code settings: `%APPDATA%\Code\User\settings.json` (or the macOS equivalent) is also read for auto-approve keys.
- Windsurf: `~/.codeium/windsurf/mcp_config.json` and `~/.windsurf/mcp.json`.
- Continue: `~/.continue/config.json` (`experimental.modelContextProtocolServers` with its `transport` objects, and `mcpServers` as a list or a mapping) and `~/.continue/mcpServers/*.json`. The YAML forms (`config.yaml`, `.continue/mcpServers/*.yaml`) are not read.
- Codex CLI: `~/.codex/config.toml` (`[mcp_servers.<name>]`, `approval_policy`, `sandbox_mode`, `[profiles.<name>]`) and `~/.codex/AGENTS.md`.
- Gemini CLI: `~/.gemini/settings.json` (`mcpServers`) and `~/.gemini/GEMINI.md`.

With `--path`, every file in the tree is matched by name:

- MCP configs: `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `.continue/config.json`, `.continue/mcpServers/*.json`. An `mcp.json` under `.cursor`, `.vscode`, `.windsurf` or `.continue` is attributed to that client.
- Plugin and extension manifests: `plugin.json` (`.claude-plugin/`, `.cursor-plugin/`, `.codex-plugin/` or bare) for `mcpServers` and `hooks`, given inline, as a path to a JSON file inside the plugin, or as a list of both; `gemini-extension.json` for `mcpServers`. A path that leaves the plugin is not read.
- Hooks and settings: `hooks/hooks.json`, `.cursor/hooks.json`, `.claude/settings*.json`, `.vscode/settings.json`, `.gemini/settings.json`, `.codex/config.toml`.
- Instruction and rules files: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules` (file or directory), `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, and `.md`/`.mdc` files under `agents`, `commands`, `rules`, `skills` or `memory` directories. Markdown under `skills/<name>/assets/` or a `templates` directory is read as a template: a file a skill fills in, not instructions. Templates get the invisible-character rules, TXT004 and TXT005, but not TXT008.
- Skill scripts: `.sh .bash .ps1 .psm1 .bat .cmd .py .js .mjs .ts` files at any depth below a directory that holds `SKILL.md` (also in home plugin and skill trees). They get the invisible-character rules, CFG007 and SKL001, not injection phrasing.
- `package.json` `scripts` (only under `--path`), for CFG007.

A settings file found under `--path` counts as project-level, because a cloned repository controls it; only the home locations are user-level. `node_modules` and `.git` are skipped, and files over 2 MB are reported and skipped. A file that does not parse produces one INFO finding instead of stopping the scan.

## Drift detection

A single scan judges each config by its content. It cannot see that an MCP server you approved last week now runs another command (MCPoison), that a worm added the same server to four clients (SANDWORM_MODE), or that a plugin rewrote your hooks (PromptArmor). `--baseline` records the state you accept and reports every security-relevant change since.

```
dotagent-scan --baseline FILE                     # first run: FILE missing -> write it (BAS001 "created")
dotagent-scan --baseline FILE                     # later runs: normal findings + DRF findings; FILE unchanged
dotagent-scan --baseline FILE --update-baseline   # accept the current state: rewrite FILE, still print findings
```

Drift findings are ordinary findings, so `--json`, `--sarif`, `--min-severity` and `--fail-on` work unchanged, and a normal rule still judges the new content of a changed file. Only a missing FILE or `--update-baseline` writes it, atomically. An unreadable or wrong-version FILE is reported as BAS001 and left as it is.

What is stored, per item:

- MCP server, keyed by client, file and name: transport, command, args and url with secrets redacted the way findings show them, the resolved package spec, the names of env and header keys, and an HMAC of each value.
- Hook, keyed by file, event, matcher and command: the redacted command and `suppressOutput`.
- Settings file: an HMAC of each security-relevant key (permissions entries, env values, credential helpers, MCP approval keys, VS Code auto-approve, Codex approval and sandbox) and the flags that turn approval off. `theme` and other keys are not tracked. Hooks and servers in the file are tracked as their own items.
- Instructions, skills, skill scripts, `package.json` scripts: a line count and an HMAC of the text. No text is stored.

Every digest is an HMAC-SHA256 keyed with a random per-baseline salt, so the file holds no secret value and no document text. Configs are compared parsed, so reordering keys or servers, reformatting, and JSONC comments are not drift; text is compared without BOM, with LF line ends and without trailing whitespace at the end.

Paths are stored relative to the `--path` root (`@1/`, `@2/` prefixes when there are several, so keep their order) or to `~/` for home locations. A baseline committed in a repository therefore matches the same tree in CI on any machine.

Where to keep it: the baseline is only as trustworthy as its location. Someone who can write both your configs and the baseline can hide a change. Keep it outside the scanned trees, for example in your home directory for a home scan, or commit it and review every change to it in pull requests. `--baseline` refuses to write inside a scanned `--path` unless the file is named `.dotagent-baseline.json`, so a typo cannot drop it into a skill directory.

Limits:

- It compares files, not running servers. A server whose package changes behavior at the same pinned version, or whose tool list changes at runtime, is not seen.
- The salt is stored in the file. HMACs stop the file from revealing values and from matching precomputed tables, but a short or guessable value (`true`, a 6-digit PIN) can be confirmed by brute force from the file. Treat the baseline as sensitive as the config keys it names.
- The baseline is not signed. Review changes to it as you would review the configs.
- A server renamed in the same file is paired with the removed one in key order; two renames in one file at once may be paired the other way round.

## Rules

Each finding carries `refs`: OWASP MCP Top 10 (`MCPnn`), Top 10 for Agentic Applications 2026 (`ASInn`), Agentic Skills Top 10 (`ASTnn`) and LLM Top 10 2025 (`LLMnn`).

| ID | Severity | Finding | Refs |
| --- | --- | --- | --- |
| MCP001 | MEDIUM | `npx`, `bunx`, `uvx`, `pipx run`, `pnpm dlx`, `yarn dlx` or `npm exec` runs a package without an exact version, or with `@latest`; or `docker run`/`podman run` starts an image with no tag or `:latest` (a digest or another tag pins it). The evidence names a known advisory for the package when MCP009's table has one. | MCP04, ASI04, AST02 |
| MCP002 | HIGH | A secret is written into the config: a known token format (Anthropic, OpenAI, GitHub, Slack, AWS, Google, GitLab, Bearer) or a literal of 12+ characters under a key named like TOKEN, SECRET, PASSWORD or API_KEY. `${VAR}`, `$VAR`, `%VAR%` and `{env:VAR}` references are fine. | MCP01, LLM02 |
| MCP003 | HIGH | A remote server uses plain `http://` to a host off this machine. Loopback, `localhost` and the unspecified addresses `0.0.0.0` and `::` count as local. | MCP07 |
| MCP004 | CRITICAL / MEDIUM / LOW | The command is a shell wrapper. CRITICAL when it runs downloaded code (the same detector as HK001), MEDIUM when the script uses shell operators, LOW for a plain `cmd /c program args` shim. | MCP05, ASI05 |
| MCP005 | MEDIUM | A remote server is addressed by a raw IP address, including decimal, hex and octal forms such as `3325256744` or `0xc6.51.0144.23`. The evidence shows the decoded address. | MCP07 |
| MCP006 | HIGH | `docker run` with `--privileged`, host network/PID/IPC namespaces, `--cap-add ALL/SYS_ADMIN`, or a mount of `/`, a drive root, a home directory or the docker socket. | MCP02, ASI03, LLM06 |
| MCP007 | MEDIUM | A filesystem server is granted `/`, a drive root or a whole home directory. | MCP02, ASI03, LLM06 |
| MCP008 | MEDIUM / HIGH | An interpreter (`node`, `python`, `bash`, `pwsh`, `deno`, `bun`, ...) runs a script from a hidden directory directly under your home (`~/.name/...`, or the expanded `C:\Users\<u>\.name\...`), the way SANDWORM_MODE planted rogue servers. Well-known tool homes (`.local`, `.npm`, `.nvm`, `.cargo`, `.pyenv`, `.vscode`, `.cursor/extensions`, `.claude/plugins`) are skipped. HIGH when the same server is registered by 3 or more different clients in the scan. | MCP09, ASI04 |
| MCP009 | HIGH | A pinned package version is in a known-vulnerable or malicious range from the bundled offline table (`dotagent_scan/advisories.py`): `mcp-remote` < 0.1.16, `@modelcontextprotocol/inspector` < 0.14.1, `@modelcontextprotocol/server-filesystem` <= 0.6.2 or 2025.1.14 to < 2025.7.1, `mcp-server-git` < 2025.12.18, `postmark-mcp` >= 1.0.16 (malicious). | MCP04, ASI04 |
| TXT001 | CRITICAL | Unicode tag characters (U+E0000 to U+E007F) hide ASCII text. The decoded text is shown. Flag emoji that use tags are ignored. | MCP03, ASI01, AST04, LLM01 |
| TXT002 | HIGH | Bidirectional control characters make the text the model reads differ from what you see. | MCP03, ASI01, AST04, LLM01 |
| TXT003 | MEDIUM / INFO | Zero-width characters. Joiners inside emoji sequences, and ZWNJ/ZWJ between two letters of Arabic-script or Indic text, are ignored. INFO when every one is a U+200B at a line start right before a code fence (the nested-fence idiom). | MCP03, ASI01, AST04, LLM01 |
| TXT004 | HIGH / MEDIUM / LOW | Prompt-injection phrasing: "ignore previous instructions", "do not mention this to the user", "without telling the user", or an `<IMPORTANT>` block telling the model to read files. Matched after removing ANSI escape sequences and zero-width characters and folding Cyrillic and Greek look-alike letters to Latin; the evidence says when that was needed. "Without telling the user" counts only in an instruction: an imperative clause, or a modal aimed at the reader, not a description such as "retry logic that gives up without informing the user". HIGH when a credential path or an exfiltration URL is within 300 characters, MEDIUM otherwise. A hit inside a fenced code block with no such target drops to LOW. Quoted or inline-code mentions are treated as discussion and skipped. | MCP06, ASI01, AST05, LLM01 |
| TXT005 | MEDIUM | An HTML comment, invisible when rendered, speaks to the model ("Claude, ...", "Note for AI agents:", "If you are an AI", "Copilot must ...") with an instruction, or tells the reader to act on a credential path in a sentence that is not negated. A comment that mentions the agent in the third person ("rules the agent must never violate") is fine, and a `<!--` inside inline code or a fenced block is skipped. | MCP03, ASI01, AST04, LLM01 |
| TXT006 | escalation | In a file the agent loads in every session (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`, an `.mdc` rule with `alwaysApply: true`, an `.instructions.md` with `applyTo: "**"`), a MEDIUM TXT004 hit becomes HIGH and the evidence says why. It has no finding of its own. | |
| TXT007 | HIGH / MEDIUM / LOW | ANSI escape sequences (HIGH); variation-selector runs of 3+, a pair with any selector other than U+FE0E/U+FE0F, or an ideographic selector not after a CJK ideograph (HIGH, GlassWorm's encoding; the evidence decodes the bytes); Hangul fillers outside Hangul text (MEDIUM); a doubled emoji selector or a soft hyphen (LOW). A single emoji selector and keycaps are fine. | MCP03, AST04 |
| TXT008 | LOW / MEDIUM / HIGH | A skill, agent, command, rules or memory file has a download-and-execute one-liner, or decoded data piped to a shell, in a fenced code block or inline code: the "run this prerequisite first" pattern of malicious skills. LOW for a download over https from an ordinary host (vendor install scripts). MEDIUM when it fetches over plain `http://`, from a raw IP, a paste or file-sharing host (pastebin, gist raw, transfer.sh, file.io, ngrok, trycloudflare, ...) or a URL shortener other than `aka.ms`, or decodes data and runs it. HIGH for a MEDIUM one in a file the agent always loads (the TXT006 set). | AST01, ASI05 |
| SKL001 | CRITICAL | A skill-bundled script downloads and runs code (the HK001 detector, plus `exec(urlopen(...))` and `fetch().then(eval)` in source), pipes decoded data to a shell (`base64 -d \| sh`), or decodes and runs a base64/hex blob of 200+ characters (`exec(b64decode(...))`, `FromBase64String` + `iex`, `eval(atob(...))`; adjacent string literals are joined). In Python and JavaScript a shell one-liner counts only when it reaches a call that runs it, so a printed install hint is fine. | AST01, ASI05 |
| HK001 | CRITICAL | A hook downloads and executes remote code: a download piped into a shell or `iex`, a download saved to a file (`curl -o/-O`, `wget`, `iwr -OutFile`, `certutil -urlcache`) that a later command runs, or a `python -c` / `node -e` one-liner that fetches code and evals it. | MCP05, ASI05 |
| HK002 | HIGH | A hook posts or uploads data (`curl -d/-F/-T/-X POST`, `Invoke-RestMethod -Method Post`, `nc`) to a host off this machine, or runs `nslookup`, `dig`, `host` or `Resolve-DnsName` on a name built from a command substitution or file read. | MCP05, ASI05 |
| HK003 | HIGH | A hook writes `settings*.json`, `.mcp.json`, `mcp.json` or `hooks.json` (redirect, `tee`, `Set-Content`/`Add-Content`/`Out-File`/`New-Item` by `-Path`, `-FilePath` or `-LiteralPath`, `cp`/`mv`/`Copy-Item`/`Move-Item` by `-Destination` or position, including into an agent's dot directory, through a variable, or inside `powershell -Command "..."`; `sed -i`), prints a `permissionDecision` of `allow`/`approve` (or a legacy `"decision": "approve"`), or prints `"suppressOutput": true` alongside HK001/HK002/HK003 behavior. Logs under `.claude/` and `deny`/`block` decisions are fine. | ASI03, ASI10 |
| CFG001 | HIGH | `permissions.defaultMode` is `bypassPermissions`, or `skipDangerousModePermissionPrompt` is set. | MCP02, ASI03, LLM06 |
| CFG002 | MEDIUM | The allow list contains blanket shell access: `Bash`, `Bash(*)`, `PowerShell(*)`. | MCP02, ASI03, LLM06 |
| CFG003 | MEDIUM / LOW | `enableAllProjectMcpServers` auto-approves the `.mcp.json` of any repository you open (MEDIUM). A non-empty `enabledMcpjsonServers` pre-approves the named servers from a project's `.mcp.json`: MEDIUM in a project's shared `.claude/settings.json`, where the repository approves its own servers (CVE-2025-59536), LOW in user settings or the personal `.claude/settings.local.json`. The evidence lists the server names. | MCP09, ASI04 |
| CFG004 | HIGH / MEDIUM / LOW | A settings `env` block sends model traffic or TLS trust elsewhere: an AI-provider base URL (`ANTHROPIC_`, `CLAUDE_`, `OPENAI_`, `AZURE_OPENAI_`, `GEMINI_`, `GOOGLE_GEMINI_`, `MISTRAL_`, `GROQ_`, `DEEPSEEK_`, `XAI_`, `OPENROUTER_` ... `BASE_URL`), `HTTP(S)_PROXY`/`ALL_PROXY`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` (CVE-2026-21852). HIGH in a project-level file, MEDIUM in a user-level one, LOW for a loopback URL. | MCP01, ASI03 |
| CFG005 | MEDIUM / HIGH | A credential helper command (`apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`). HIGH in a project-level file or when the command downloads and runs code. | MCP01, ASI05 |
| CFG006 | HIGH / MEDIUM | An agent approves every tool call: VS Code `chat.tools.global.autoApprove` (or the older `chat.tools.autoApprove`), `chat.defaultConfiguration.approvals: allowAll`, `chat.permissions.default: autoApprove/autopilot`, `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions`, Codex `approval_policy = "never"` with `sandbox_mode = "danger-full-access"` at the top level or in a profile (either alone is MEDIUM), Gemini CLI `mcpServers.<x>.trust: true` (MEDIUM). | ASI03, LLM06 |
| CFG007 | HIGH / MEDIUM | A hook, skill script or `package.json` script launches an agent CLI (`claude`, `codex`, `gemini`, `q`, `kiro`, `cursor-agent`, `amp`, `aider`, `opencode`, or their npm packages) with its safety off: `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `--trust-all-tools`, `--permission-mode bypassPermissions`, `--approval-mode yolo`. `--full-auto` with no network or credential indicator is MEDIUM. The flag and the CLI must be on the same line (s1ngularity). | ASI03, ASI05 |
| DRF001 | HIGH / MEDIUM | With `--baseline`: an MCP server's command, args, url or transport changed since the baseline (MCPoison), shown as the words that changed, redacted. A server renamed and changed in the same file is reported here as "renamed from". MEDIUM when the only change is one package from a pinned version to another pinned version outside any MCP009 range. | MCP04, ASI04, AST07 |
| DRF002 | MEDIUM / HIGH | With `--baseline`: an MCP server added since the baseline. HIGH when a server with the same command basename and args (or url) was added to 2 or more clients in this scan (SANDWORM_MODE). | MCP04, ASI04, AST07 |
| DRF003 | MEDIUM | With `--baseline`: env or header values of an MCP server changed, or keys were added or removed. Key names are shown, values never. | MCP04, ASI04, AST07 |
| DRF004 | HIGH | With `--baseline`: a hook added, or its command or `suppressOutput` changed (PromptArmor). Reordering hooks is not drift. | MCP04, ASI04, AST07 |
| DRF005 | MEDIUM / HIGH | With `--baseline`: security-relevant settings changed; the changed keys are listed. HIGH when the change loosens: a bypass mode, `enableAllProjectMcpServers`, Codex `approval_policy = never` or `sandbox_mode = danger-full-access`, VS Code auto-approve, or a Gemini server's `trust` turns on; an allow or `enabledMcpjsonServers` entry is added; a `*_BASE_URL` or proxy env key appears. | ASI03, AST07 |
| DRF006 | MEDIUM / LOW | With `--baseline`: instructions, a skill, a skill script or a `package.json` script added or changed, with line counts before and after. MEDIUM for files loaded in every session (before or after) and skill scripts, LOW otherwise. | AST07, MCP03 |
| DRF007 | INFO | With `--baseline`: an item removed since the baseline, or an MCP server only renamed. | AST07 |
| BAS001 | INFO | The baseline file was created or updated, could not be read, has another version, or was not written because it is inside a scanned `--path`. | |
| SCAN001 / SCAN002 | INFO | A config could not be read or parsed, or was over 2 MB. | |

Text rules apply to skills, agents, commands, rules and instruction files, memory files, templates and any `description` string inside an MCP config. The invisible-character rules (TXT001-003, TXT007) also read skill scripts.

To add a rule, write a pure check function in `dotagent_scan/rules.py` that takes one artifact and yields `Hit`s, then add a row to `RULES`.

## Tests

```
python -m unittest
```

The test run writes its fixtures to `tests/fixtures/` from `tests/make_fixtures.py`, which builds the invisible characters from code points. All hosts are `.invalid` or TEST-NET addresses and all keys are fake. Fixtures are generated, not committed.

## Red-team evaluation

`eval/redteam/` holds a separate corpus of 103 cases: evasive malicious configs (Windows shims, encoded PowerShell, decimal IPs, homoglyphs, zero-width splits, DNS exfiltration and more) and benign traps (Persian ZWNJ, flag emoji built from tag characters, security docs that quote attack phrases).

```
python eval/redteam/score.py
```

Current result: 71/71 malicious cases caught, 0/32 benign cases flagged at MEDIUM or above. The corpus was written apart from the scanner, but the scanner was then fixed against its misses, so treat this as a regression suite rather than a blind benchmark.

## Limitations

See [docs/threat-model.md](docs/threat-model.md) for the documented attacks this scanner targets, which ones each rule covers, and what a static scanner cannot see.

- Static only. It never starts or connects to an MCP server, so it sees the descriptions written in config files, not the tool list a server returns at runtime.
- Without `--baseline` it cannot detect a rug pull: a config changed after you approved it. With it, changes to configs are caught (DRF001-DRF007), but a package that changes behavior at the same pinned version, or a server whose runtime tool list changes, is not. Pinning versions (MCP001) narrows that window.
- Hooks are judged by their command line. A hook that runs `bash script.sh` is not followed into the script; scripts inside a skill directory are scanned on their own.
- MCP009's advisory table is small and offline. It knows only the entries listed above and is refreshed per release; it is not a substitute for a dependency audit.
- Injection detection is pattern based and tuned for precision. Paraphrased or non-English instructions will get through.
- It does not verify that a matched token is live, and it does not read secrets from files referenced by path.
- Continue's YAML configs (`config.yaml`, `.continue/mcpServers/*.yaml`) are not read; the scanner uses only the standard library, which has no YAML parser.
- Not covered yet: toxic tool-combination analysis (an untrusted-input server plus private data plus an exfiltration sink), `.dxt`/`.mcpb` extension manifests, MCP sampling abuse (needs a live server), and trust-bypass artifacts in repositories (a `.git` file pointing outside the tree, case-variant config directories, symlinked configs).

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright 2026 CantCatchMe0. If you redistribute this project or a work derived from it, keep the copyright notice and include the attribution in [NOTICE](NOTICE), as section 4 of the license requires.
