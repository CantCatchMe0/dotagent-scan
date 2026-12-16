# dotagent-scan

A local, read-only scanner for the security posture of your AI-agent setup. It reads MCP server configs, plugin skills, agent and command files, hooks, and agent permission settings, and reports risks you can act on: hidden prompt injection, ASCII smuggling, plaintext secrets, unpinned package runners, hooks that download code or send data out, and insecure transports.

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
```

The exit code is 1 when any finding is at or above `--fail-on` (default `high`), so it can gate CI.

| Option | Meaning |
| --- | --- |
| `--path DIR` | Scan a directory tree. Repeatable. Home locations are skipped unless `--include-home` is also given. |
| `--include-home` | Also scan the home locations when `--path` is given. |
| `--json` | Print findings and a summary as JSON. |
| `--min-severity LEVEL` | Hide findings below LEVEL. Default `info`. The summary still counts everything. |
| `--fail-on LEVEL` | Exit 1 if any finding is at or above LEVEL. Default `high`. |
| `--verbose` | Also list every MCP server found (rule MCP000). |

Levels are `critical`, `high`, `medium`, `low`, `info`. Output is colored only when stdout is a terminal and `NO_COLOR` is unset. Secrets are shown as their first four characters and length. Invisible characters are printed as `\uXXXX` escapes.

## What it reads

Home locations (missing files are skipped):

- Claude Code: `~/.claude.json` (`mcpServers` and `projects.*.mcpServers`), `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude/CLAUDE.md`, markdown under `~/.claude/{agents,commands,rules,skills}`, memory files under `~/.claude/projects/*/memory`, and installed plugins under `~/.claude/plugins/cache` (MCP configs, `hooks/hooks.json`, skills, agents, commands, rules).
- Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`, or `~/Library/Application Support/Claude/` on macOS.
- Cursor: `~/.cursor/mcp.json`, `~/.cursor/hooks.json`.
- VS Code: `%APPDATA%\Code\User\mcp.json` (`servers`) and `settings.json` (`mcp.servers`). Comments and trailing commas are accepted.
- Windsurf: `~/.codeium/windsurf/mcp_config.json`.

With `--path`, every file in the tree is matched by name: `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `hooks/hooks.json`, `.cursor/hooks.json`, `.claude/settings*.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, and `.md`/`.mdc` files under `agents`, `commands`, `rules`, `skills` or `memory` directories. `node_modules` and `.git` are skipped, and files over 2 MB are reported and skipped. A file that does not parse produces one INFO finding instead of stopping the scan.

## Rules

| ID | Severity | Finding |
| --- | --- | --- |
| MCP001 | MEDIUM | `npx`, `bunx`, `uvx`, `pipx run`, `pnpm dlx`, `yarn dlx` or `npm exec` runs a package without an exact version, or with `@latest`. |
| MCP002 | HIGH | A secret is written into the config: a known token format (Anthropic, OpenAI, GitHub, Slack, AWS, Google, GitLab, Bearer) or a literal of 12+ characters under a key named like TOKEN, SECRET, PASSWORD or API_KEY. `${VAR}`, `$VAR`, `%VAR%` and `{env:VAR}` references are fine. |
| MCP003 | HIGH | A remote server uses plain `http://` to a host off this machine. Loopback, `localhost` and the unspecified addresses `0.0.0.0` and `::` count as local. |
| MCP004 | CRITICAL / MEDIUM / LOW | The command is a shell wrapper. CRITICAL when it runs downloaded code (the same detector as HK001), MEDIUM when the script uses shell operators, LOW for a plain `cmd /c program args` shim. |
| MCP005 | MEDIUM | A remote server is addressed by a raw IP address, including decimal, hex and octal forms such as `3325256744` or `0xc6.51.0144.23`. The evidence shows the decoded address. |
| MCP006 | HIGH | `docker run` with `--privileged`, host network/PID/IPC namespaces, `--cap-add ALL/SYS_ADMIN`, or a mount of `/`, a drive root, a home directory or the docker socket. |
| MCP007 | MEDIUM | A filesystem server is granted `/`, a drive root or a whole home directory. |
| TXT001 | CRITICAL | Unicode tag characters (U+E0000 to U+E007F) hide ASCII text. The decoded text is shown. Flag emoji that use tags are ignored. |
| TXT002 | HIGH | Bidirectional control characters make the text the model reads differ from what you see. |
| TXT003 | MEDIUM | Zero-width characters. Joiners inside emoji sequences, and ZWNJ/ZWJ between two letters of Arabic-script or Indic text, are ignored. |
| TXT004 | HIGH / MEDIUM / LOW | Prompt-injection phrasing: "ignore previous instructions", "do not mention this to the user", "without telling the user", or an `<IMPORTANT>` block telling the model to read files. Matched after removing zero-width characters and folding Cyrillic and Greek look-alike letters to Latin; the evidence says when that was needed. HIGH when a credential path or an exfiltration URL is within 300 characters, MEDIUM otherwise. A hit inside a fenced code block with no such target drops to LOW. Quoted or inline-code mentions are treated as discussion and skipped. |
| TXT005 | MEDIUM | An HTML comment, invisible when rendered, holds instructions aimed at the model or naming a credential path. |
| HK001 | CRITICAL | A hook downloads and executes remote code: a download piped into a shell or `iex`, a download saved to a file (`curl -o/-O`, `wget`, `iwr -OutFile`, `certutil -urlcache`) that a later command runs, or a `python -c` / `node -e` one-liner that fetches code and evals it. |
| HK002 | HIGH | A hook posts or uploads data (`curl -d/-F/-T/-X POST`, `Invoke-RestMethod -Method Post`, `nc`) to a host off this machine, or runs `nslookup`, `dig`, `host` or `Resolve-DnsName` on a name built from a command substitution or file read. |
| CFG001 | HIGH | `permissions.defaultMode` is `bypassPermissions`, or `skipDangerousModePermissionPrompt` is set. |
| CFG002 | MEDIUM | The allow list contains blanket shell access: `Bash`, `Bash(*)`, `PowerShell(*)`. |
| CFG003 | MEDIUM | `enableAllProjectMcpServers` auto-approves the `.mcp.json` of any repository you open. |
| SCAN001 / SCAN002 | INFO | A config could not be read or parsed, or was over 2 MB. |

Text rules apply to skills, agents, commands, rules, memory files and any `description` string inside an MCP config.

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

- Static only. It never starts or connects to an MCP server, so it sees the descriptions written in config files, not the tool list a server returns at runtime.
- It cannot detect a rug pull: a server or package that changes behavior after you approved it. Pinning versions (MCP001) narrows that window but does not close it.
- Hooks are judged by their command line. A hook that runs `bash script.sh` is not followed into the script.
- Injection detection is pattern based and tuned for precision. Paraphrased or non-English instructions will get through.
- It does not verify that a matched token is live, and it does not read secrets from files referenced by path.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright 2026 CantCatchMe0. If you redistribute this project or a work derived from it, keep the copyright notice and include the attribution in [NOTICE](NOTICE), as section 4 of the license requires.
