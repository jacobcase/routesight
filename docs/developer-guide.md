# routesight Developer Guide

Setup for contributing to routesight, including the Claude Code plugin
configuration this project relies on. End-user documentation for running the
`routesight` binary lives in `user-guide.md`.

## Prerequisites

- **Go toolchain** — pinned via `go/go.mod` `toolchain` directive; recent Go
  versions auto-download the pinned version.
- **`gopls`** — install a pinned version (e.g. `go install golang.org/x/tools/gopls@v0.18.1`, never unpinned in CI/Makefiles). The `gopls-lsp` plugin requires it on `$PATH`.
- **`gh` CLI**, authenticated — `brew install gh && gh auth login`. The
  `gh-cli@trailofbits` plugin redirects Claude's GitHub fetches through it.
- **`gpg`** — `brew install gnupg`. Used to verify plugin marketplace
  signatures.
- **Claude Code** — install from https://claude.com/claude-code.

## Plugin configuration

Project-shared plugin config is committed at `.claude/settings.json`. Local-only
state (permissions, allowlists) lives in `.claude/settings.local.json` and is
gitignored.

### One-time plugin setup

After cloning, register the public marketplaces this project uses (declaring them
in `.claude/settings.json` is a hint; the harness still requires explicit
trust):

```
/plugin marketplace add bufbuild/claude-plugins
/plugin marketplace add wshobson/agents
/plugin marketplace add trailofbits/skills
/reload-plugins
```

After reload, `/plugin` should match the active set in `.claude/settings.json`
`enabledPlugins` (10 enabled plugins, including local `jcase` Go/review skills
where configured). Disabled by default:

- `zeroize-audit@trailofbits` — bundles an unpinned third-party MCP server
  (`oraios/serena`); off until upstream pins a commit. The plugin targets
  C/C++/Rust crypto code, not Go, so disabling is also no functional loss.

### GPG signature bootstrap

Plugin marketplace updates should be verified before applying. Import the
GitHub signing key once:

```bash
# GitHub's web-flow signing key — covers commits merged via GitHub UI / Dependabot.
# Used by trailofbits, bufbuild, wshobson/agents, anthropic-agent-skills.
curl -sL https://github.com/web-flow.gpg | gpg --import
```

Verify any marketplace's HEAD:

```bash
git -C ~/.claude/plugins/marketplaces/trailofbits verify-commit HEAD
```

A `Good signature from "GitHub <noreply@github.com>"` proves the commit
transited GitHub's infrastructure rather than an individual maintainer's
personal signing key; still inspect the diff before merging.

### Updating plugins safely

Marketplaces don't auto-update. Use a plugin-audit skill — invoke
Claude with phrases like "audit the plugins", "check for plugin updates", or
"update plugins". The skill walks fetch → signature verify → diff inspection
→ surface new hooks/MCP servers/scripts → user confirmation → merge.

Manual equivalent if you don't want to invoke the skill:

```bash
git -C ~/.claude/plugins/marketplaces/<id> fetch
git -C ~/.claude/plugins/marketplaces/<id> verify-commit origin/main
git -C ~/.claude/plugins/marketplaces/<id> log --oneline HEAD..origin/main
git -C ~/.claude/plugins/marketplaces/<id> diff HEAD..origin/main \
  -- '**/*.json' '**/*.sh' '**/.mcp.json'
# inspect; if clean:
git -C ~/.claude/plugins/marketplaces/<id> merge --ff-only origin/main
```

Then `/reload-plugins` and confirm the reload counts (plugins / skills / agents
/ hooks / MCP servers / LSP servers) match expectations.

## Local permissions

`.claude/settings.local.json` accumulates per-developer Bash and WebFetch
allowlists from interactive use. Two rules:

- Never commit it (already gitignored).
- Avoid wildcards like `Bash(curl *)` that defeat URL-pinned entries; prefer
  per-host or per-URL grants. The `gh-cli` plugin will redirect most GitHub
  curls to `gh` invocations regardless.

## Plugin reference

Brief notes on each plugin enabled in `.claude/settings.json`.

| Plugin | Marketplace | Role |
|---|---|---|
| `gopls-lsp` | claude-plugins-official | Go LSP — diagnostics, jump-to-def |
| `protobuf` | buf-plugins | Activates on `.proto` / `buf.yaml` edits |
| `security-scanning` | claude-code-workflows | SAST, OWASP, threat modeling |
| `gh-cli` | trailofbits | Redirects Claude GitHub fetches through `gh` |
| `audit-context-building` | trailofbits | Builds architectural context for audits |
| `insecure-defaults` | trailofbits | Detects fail-open defaults |
| `sharp-edges` | trailofbits | Footgun / misuse-resistance review |
| `golang-backend` | jcase | Local Go backend engineering skills |
| `golang-essentials` | jcase | Local Go idioms and tooling skills |
| `plan-review` | jcase | Local design and plan review skills |
