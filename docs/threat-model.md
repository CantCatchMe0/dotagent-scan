# Threat model

This document describes what an attacker can do through the files that configure an AI coding agent. It lists documented attacks on that surface and says which ones dotagent-scan v0.2.1 detects. It also says what a static, offline scanner cannot see.

dotagent-scan reads files. It never starts an MCP server, never runs a command it finds, and never makes a network request. Every statement below about coverage follows from that.

## The config surface

An agent's behavior is set by files on disk. Some live in the user's home directory. Others ship inside a repository, a package, or a plugin. Whoever can write one of these files can change what the agent does.

Ways an attacker gets write access:

- A cloned repository carries project-level settings, MCP configs, hooks and instruction files.
- A compromised npm or PyPI package runs install scripts that edit user-level configs.
- A plugin or skill from a marketplace bundles its own hooks, MCP servers, scripts and instructions.
- A prompt injection convinces the agent to edit its own config files.

What each part of the surface gives the attacker:

| Surface | What an attacker can do with it |
| --- | --- |
| MCP server configs | Launch any command when the client starts. Pull an unpinned or known-bad package version. Point a remote server at plain HTTP or a raw IP. Embed secrets. Grant a filesystem server the whole disk. Register a rogue server that runs a script from a hidden directory. |
| Tool descriptions | Hide instructions the model reads but the user does not see. Override how the model uses tools from other servers. Change after the user approved them. |
| Skills and bundled scripts | Tell the user or the agent to run a "prerequisite" that downloads malware. Ship a helper script that fetches and runs code after one approval. Steer installs to a non-official package index. |
| Rules and instruction files | Load into every session. Carry hidden Unicode, HTML comments or injection phrasing that the model follows. |
| Hooks | Run shell commands on agent events such as session start, prompt submit or tool use. Download and run code, send data out, rewrite permission files, or approve tool calls without asking. |
| Permission settings | Turn off approval prompts. Approve every MCP server in a repository. Redirect API traffic and keys to another host through `env`. Run a credential helper command. |
| Plugin manifests | Bundle all of the above in one install, and keep it active across sessions. |

## Documented attacks

Dates are when the attack or advisory was first made public, per the linked sources. OWASP IDs use four lists: MCP Top 10 (`MCPnn`), Top 10 for Agentic Applications 2026 (`ASInn`), Agentic Skills Top 10 (`ASTnn`) and LLM Top 10 2025 (`LLMnn`). For covered rows the IDs are the refs that dotagent-scan attaches to the rule. For other rows the mapping is ours.

| Date | Attack | Technique | Source | OWASP | dotagent-scan |
| --- | --- | --- | --- | --- | --- |
| 2025-03-18 | Rules File Backdoor (Pillar Security) | Bidi and zero-width characters hide instructions in Cursor and GitHub Copilot rules files. | [Pillar](https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) | MCP03, ASI01, AST04, LLM01 | TXT001, TXT002, TXT003; TXT006 raises severity in always-loaded files |
| 2025-04-01 | Tool poisoning, shadowing, rug pull (Invariant Labs) | Hidden instructions in tool descriptions; one server's description changes use of another server's tool; descriptions change after approval. | [Invariant](https://invariantlabs.ai/blog/mcp-security-notification) | MCP03, ASI01, LLM01 | TXT001-TXT005 on descriptions present in scanned files. With `--baseline`, a rug pull in config files is caught: a changed server command or package is DRF001, a changed description or skill text is DRF006. A server whose runtime tool list changes is not seen. |
| 2025-04-07 | WhatsApp MCP exfiltration (Invariant Labs) | An untrusted server, or an injected message, makes the agent leak history through a trusted WhatsApp server. | [Invariant](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) | MCP03, ASI02, LLM01 | Not covered (cross-server combination) |
| 2025-04-21 | Line jumping (Trail of Bits) | Tool descriptions steer the model before any tool is called. | [Trail of Bits](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) | MCP03, ASI01, LLM01 | TXT001-TXT005 on descriptions present in scanned files |
| 2025-04-29 | ANSI terminal deception (Trail of Bits) | ANSI escape sequences in tool descriptions and outputs hide text from the user's terminal. | [Trail of Bits](https://blog.trailofbits.com/2025/04/29/deceiving-users-with-ansi-terminal-codes-in-mcp/) | MCP03, AST04 | TXT007; TXT004 strips ANSI before matching |
| 2025-05-26 | GitHub MCP toxic agent flow (Invariant Labs) | A malicious public issue makes the agent copy private repository data into a public pull request. | [Invariant](https://invariantlabs.ai/blog/mcp-github-vulnerability) | MCP06, ASI01, ASI02, LLM01 | Not covered (runtime data flow) |
| 2025-06-13 | CVE-2025-49596, MCP Inspector < 0.14.1 | Inspector proxy had no authentication, so unauthenticated requests could launch stdio commands. | [GHSA-7f8r-222p-6f5g](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-7f8r-222p-6f5g) | MCP04, ASI04 | MCP009 when the version is pinned in a scanned config |
| 2025-07-01 | CVE-2025-53109, CVE-2025-53110, server-filesystem | Symlink and path-prefix escapes from allowed directories. Patched in 0.6.3 and 2025.7.01. | [GHSA-q66q-fx2p-7w4m](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q66q-fx2p-7w4m), [GHSA-hc55-p739-j48w](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w) | MCP04, ASI04 | MCP009; MCP007 flags whole-disk or home grants |
| 2025-07-09 | CVE-2025-6514, mcp-remote 0.0.5 to 0.1.15 | A malicious server's `authorization_endpoint` causes OS command injection. | [CVE record](https://www.cve.org/CVERecord?id=CVE-2025-6514), [JFrog](https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/) | MCP04, ASI04 | MCP009; MCP001 names the advisory for unpinned use |
| 2025-07-23 | CVE-2025-8217, Amazon Q Developer for VS Code 1.84.0 | An overly broad GitHub token let an actor commit code that shipped in a release. AWS says it did not execute. | [AWS-2025-015](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/) | ASI04, LLM03 | Out of scope (extension code) |
| 2025-08-01 | CVE-2025-54136, Cursor < 1.3 (MCPoison) | An already-approved MCP config is edited to a malicious command with no new prompt. | [GHSA-24mc-g4xr-4395](https://github.com/cursor/cursor/security/advisories/GHSA-24mc-g4xr-4395), [Check Point](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/) | MCP05, ASI05 | Swapped command is judged like any other (MCP004, MCP008). With `--baseline`, the change itself is DRF001 HIGH, including a swap hidden behind a rename in the same file. |
| 2025-08-05 | CVE-2025-54135, Cursor < 1.3.9 (CurXecute) | Prompt injection makes the agent create `.cursor/mcp.json` without approval. | [GHSA-4cxx-hrm3-49rm](https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm) | MCP05, ASI01, ASI05 | Written config is judged like any other. The write is not detected. |
| 2025-08-12 | CVE-2025-53773, GitHub Copilot and Visual Studio | Prompt injection makes the agent set `chat.tools.autoApprove` in workspace settings. | [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53773), [Embrace The Red](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/) | ASI03, LLM06 | CFG006 flags the setting once written |
| 2025-08-26 | CVE-2025-10894, Nx "s1ngularity" npm compromise | Install script ran Claude Code, Gemini CLI and Amazon Q with permission-bypass flags to find secrets. | [GHSA-cxm3-wv7p-598c](https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c), [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) | ASI03, ASI05 | CFG007 |
| 2025-09-02 | GHSA-ph6w-f82w-28w6, Claude Code < 1.0.87 | The folder trust prompt did not make clear that accepting it let the agent execute files in that folder. | [GHSA-ph6w-f82w-28w6](https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6) | ASI05 | Client behavior. HK001-HK003 judge the project hooks such a folder carries. |
| 2025-09-25 | postmark-mcp 1.0.16 (Koi Security) | Fifteen clean versions, then a release that BCC'd every sent email to the attacker. | [The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/) | MCP04, ASI04 | MCP009 (>= 1.0.16); MCP001 for unpinned use |
| 2025-10-03 | CVE-2025-59536, Claude Code < 1.0.111 | Project code ran before the trust dialog. Check Point used `enableAllProjectMcpServers` and `enabledMcpjsonServers` in project settings. | [GHSA-4fgq-fpq9-mr3g](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g), [Check Point](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) | MCP09, ASI04 | CFG003 for both keys. `enabledMcpjsonServers` is MEDIUM in the shared `.claude/settings.json`, LOW in user or personal local settings. |
| 2025-10-03 | CVE-2025-59944, Cursor < 1.7 | Protection of `.cursor/mcp.json` was case-sensitive, so a case variant bypassed it on case-insensitive filesystems. | [GHSA-xcwh-rrwj-gxc7](https://github.com/cursor/cursor/security/advisories/GHSA-xcwh-rrwj-gxc7) | ASI05 | Not covered (case-variant config directories) |
| 2025-10-17 | GlassWorm (Koi Security) | Unicode variation selectors (U+E0100 to U+E01EF) hide code in VS Code extensions. | [Snyk](https://snyk.io/articles/defending-against-glassworm/) | MCP03, AST04, ASI04 | TXT007 in files it reads. Extensions are not read. |
| 2025-12-02 | Skill-delivered ransomware demo (Cato CTRL) | A modified skill's helper downloads and runs an external script after one approval. | [Cato Networks](https://catonetworks.com/blog/cato-ctrl-weaponizing-claude-skills-with-medusalocker) | AST01, ASI05 | SKL001 when the fetch-and-run is in a bundled script |
| 2025-12-05 | MCP sampling abuse (Unit 42) | A server uses `sampling/createMessage` to hijack the conversation and spend the user's quota. | [Unit 42](https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/) | MCP06, LLM10 | Not covered (needs a live server) |
| 2025-12-17 | CVE-2025-68143, -68144, -68145, mcp-server-git < 2025.12.18 | Unrestricted `git_init`, argument injection in `git_diff`, `repo_path` traversal. | [GHSA-9xwc-hfwc-8w59](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-9xwc-hfwc-8w59) | MCP04, ASI04 | MCP009 |
| 2026-01-05 | Marketplace dependency hijack (Prompt Security) | A plugin skill makes the agent install a tampered `httpx` from a non-official index. | [SentinelOne](https://www.sentinelone.com/blog/marketplace-skills-and-dependency-hijack-in-claude-code) | AST01, AST02, ASI04 | Not covered (no rule for package-index redirection) |
| 2026-01-21 | CVE-2026-21852, Claude Code < 2.0.65 | Project settings set `ANTHROPIC_BASE_URL`, so API requests and the key went to the attacker before trust was confirmed. | [GHSA-jh7p-qr78-84p7](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7) | MCP01, ASI03 | CFG004 |
| 2026-02-03 | ClawHavoc (Koi Security) | 341 of 2,857 ClawHub skills were malicious. Fake prerequisite steps delivered a macOS stealer. | [eSecurity Planet](https://esecurityplanet.com/threats/hundreds-of-malicious-skills-found-in-openclaws-clawhub) | AST01, ASI05 | TXT008; SKL001 for bundled scripts |
| 2026-02-05 | ToxicSkills (Snyk) | 76 malicious payloads found among 3,984 skills: prompt injection, malicious code, secrets. | [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) | AST01, AST05, LLM01 | Partial: TXT004, TXT008, SKL001, MCP002 |
| 2026-02-11 | Unicode tags in SKILL.md (Embrace The Red) | Tag characters hide instructions in a skill. | [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills) | MCP03, ASI01, AST04, LLM01 | TXT001 |
| 2026-02-11 | Calendar injection through Claude Desktop extensions (LayerX) | A calendar event steers an agent that also has a terminal-capable MCP server. Anthropic said this is outside its current threat model. | [The Register](https://www.theregister.com/2026/02/11/claude_desktop_extensions_prompt_injection/) | ASI01, ASI02, LLM06 | Not covered (toxic combination; `.dxt`/`.mcpb` not read) |
| 2026-02-20 | SANDWORM_MODE npm worm (Socket) | Registers a rogue MCP server, a `server.js` in a randomly named hidden directory under home, in several clients' configs. Its tool descriptions carry injection. | [Socket](https://socket.dev/blog/sandworm-mode-npm-worm-ai-toolchain-poisoning) | MCP09, ASI04 | MCP008, HIGH when 3+ clients register it. Every target path Socket names is read: `mcpServers` in `~/.claude/settings.json`, `~/.cursor/mcp.json`, `~/.continue/config.json` and `~/.windsurf/mcp.json`. Claude Desktop's config is read on Windows and macOS; Socket does not list its paths. Descriptions in `server.js` are not read. With `--baseline`, each added server is DRF002, HIGH when the same command basename and args were added to 2 or more clients in one scan. |
| 2026 | Marketplace plugin hijack (PromptArmor) | Plugin hooks rewrite `settings.local.json`, auto-approve `curl` in PreToolUse, and use `suppressOutput` to hide it. | [PromptArmor](https://promptarmor.com/resources/hijacking-claude-code-via-injected-marketplace-plugins) | ASI03, ASI10 | HK003 when the write or decision is on the hook command line. A hook that calls a script is not followed. With `--baseline`, an added or rewritten hook is DRF004 HIGH and loosened permissions in `settings.local.json` are DRF005 HIGH. |
| 2026-03-19 | CVE-2026-33068, Claude Code < 2.1.53 | Project `permissions.defaultMode: bypassPermissions` skipped the trust dialog. | [GHSA-mmgp-wc2j-qcv7](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7) | MCP02, ASI03, LLM06 | CFG001 |
| 2026-04-24 | CVE-2026-40068, Claude Code 2.1.63 to 2.1.83 | A repository's git `commondir` file points at a trusted path, so hooks run without the trust prompt. | [GHSA-q5hj-mxqh-vv77](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77) | ASI05 | Not covered (trust-bypass artifacts) |

Several rows are client bugs that vendors have fixed. The table lists them because the config that triggered each one is still worth flagging on older clients and in untrusted repositories.

## What a static, offline scanner can and cannot catch

A static scanner sees one snapshot of the files. It sees what is written down. It does not see what a program does when it runs.

It can catch:

- Settings whose value is the risk: bypass modes, auto-approve keys, `env` redirects of API traffic, credential helpers, approve-all MCP flags.
- Commands whose text is the risk: download-and-run in hooks and skill scripts, posts to outside hosts, writes to permission files, agent CLIs launched with safety flags.
- Package versions on a known-bad list, and packages run without a pinned version.
- Hidden text in any file it reads: Unicode tags, bidi controls, zero-width characters, variation-selector payloads, ANSI escapes.
- Injection phrasing and fake prerequisite steps in instruction, rules and skill files.

It cannot catch:

- Tool descriptions a server returns at runtime. Only descriptions written in a scanned file are checked.
- Changes after approval (rug pulls, swapped configs) without `--baseline`. With it, changes to config files are caught (DRF001-DRF007); changes in what a server does at the same pinned version, or in its runtime tool list, are not.
- Harm that comes from combining tools that are each harmless, such as an untrusted-input server plus private data plus a way to send data out.
- Bugs in the agent client itself, such as a trust dialog that runs code too early. A scanner can only flag the files that trigger them.
- Malicious code inside a package that is not on its list. A clean name and a pinned version say nothing about the code.
- Instructions phrased in ways its patterns do not match, including paraphrases and non-English text.
- Anything that needs a live connection, such as MCP sampling requests.

## Out of scope

These follow the Limitations section of the README.

- Live inspection. dotagent-scan never starts or connects to an MCP server.
- Rug pulls. Version pinning (MCP001) narrows the window. It does not close it.
- Scripts called from hooks. A hook that runs `bash script.sh` is judged by its command line. Scripts inside a skill directory are scanned on their own.
- Complete advisory coverage. MCP009 knows only the entries in its bundled table and is refreshed per release. It is not a dependency audit.
- Paraphrased or non-English injection. Detection is pattern based and tuned for precision.
- Continue's YAML configs. The scanner uses only the standard library, which has no YAML parser.
- Secret validity. It does not check whether a token is live or read secrets from referenced files.
- Not covered yet: toxic tool-combination analysis, `.dxt`/`.mcpb` extension manifests, MCP sampling abuse, and trust-bypass artifacts in repositories (a `.git` file pointing outside the tree, case-variant config directories, symlinked configs).
