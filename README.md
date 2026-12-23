# pi-guard

Minimal guardrail extension for [pi](https://pi.dev): blocks the agent from reading or
writing sensitive paths, with **teaching reasons** instead of a bare "no".

As simple as pi-protected-paths, as persuasive as pi-heimdall on the block
message, one file of config you own.

## Install

Local repo (this checkout), add to `~/.pi/agent/settings.json`:

```json
{ "packages": ["~/.pi/repos/pi-guard"] }
```

When published, flip to the remote (`git:codeberg.com/<user>/pi-guard`) or
`pi install git:codeberg.com/<user>/pi-guard`.

## How it works

One `tool_call` hook, four checks:

- `read` / `write` / `edit` on a denied path → blocked.
- bash command with a **content reader** (`cat`, `grep`, `sed`, `xxd`, `base64`,
  `gzip -cd`, `tar`, …) touching a denied path → blocked. `wc -l < denied-file` is
  allowed: it reveals nothing. Pipes don't bypass: each statement must be clean
  on its own, so `cat secret | wc -l` blocks too.
- bash **writers** (`>`, `>>`, `tee`, `rm`, `mv`, `cp`, …) touching a denied path →
  blocked.
- Every block returns a reason that names the denial, gives an alternative, lists
  the bypass channels not to try, and instructs the model never to disable the
  protection. A TUI notification shows each block.

Accepted gaps (this is a safety net against accident, not a sandbox):
`python3 -c "open(...)"`, `ssh host cat file`. For real isolation, that is
bubblewrap territory (see pi-heimdall's sandbox).

## Config

Everything lives in **one file**: `~/.pi/agent/pi-guard.json` (created on first
run, pre-filled with shipped defaults — cmd tables and env regex rules; you own
it from then on, guard never rewrites it). Path rules ship as code defaults for
the layered path system (see below).

```json
{
  "behavior": {
    "pathRules": { "enabled": true },
    "cmdRules": { "enabled": true },
    "envRules": { "enabled": true, "ignoreCase": true,
                  "redactSmart": true, "redactSmartNonMatch": false }
  },
  "pathRules": [],
  "envRules": [
    { "var": "(\\\\b|_)CREDENTIALS?$", "access": "redact" }
  ],
  "cmdRules": { "allowed": [...], "denied": [...], "prefixes": [...] }
}
```

**Path rules** — layered config (unique among the three surfaces because they
support per-project consent):

1. `<project>/.pi/pi-guard.json` (only if the project is consented, full authority)
2. `~/.pi/agent/pi-guard.json` `pathRules` array (your rules)
3. `<repo>/pi-guard.json` `pathRules` array (shipped defaults; skip with
   `behavior.pathRules.defaults: false` in the winning layer)

```json
{
  "pathRules": [
    { "pattern": "**/.env.{example,template,j2}", "access": "allow" },
    "**/.env",                       // bare string = deny (default access)
    "**/.env.{json,toml,yaml,local,dev,prod,staging}",  // config/env suffixes = deny
    { "pattern": "**/*.pem", "access": "deny", "reason": "certificates" }
  ]
}
```

First matching rule wins — put overrides earlier in the list / earlier in the
scan order. `deny` blocks reads and writes; `allow` passes. `reason` (optional)
overrides the auto-generated block message.

**Patterns**: extended globs (`**`, `*`, `?`, `{a,b}`, `[a-z]`), with `~`,
`$HOME`, `$VAR`, `${VAR}` expansion — expanded values are treated literally, and
a missing variable makes the rule unable to match (with a warning). A pattern
prefix `regex:` is reserved syntax for future use.

**Project consent** — guard maintains `~/.pi/agent/pi-guard-projects.json`
(generated file; an existing legacy `guard-paths.json` is migrated once):

```json
{ "allowed": ["/home/you/src/myorg"], "declined": ["/home/you/src/untrusted/repo"] }
```

Entering a project with a local `.pi/pi-guard.json` that is on neither list asks
once per project ("load local guard rules?"); yes → recorded under `allowed`,
no → under `declined`. Entries accept globs, so `"~/src/myorg/**"` trusts a
whole tree without asking. Unlisted project rules are skipped in headless/no-UI
runs. Projects never write config — only the user consents.

Settings changes apply after `pi`'s `/reload`; the consent registry is
consulted fresh each session start.

## What is protected by default

`**/.env` and `.env.*` with config extensions (json, toml, yaml, ini, …) or
environment names (local, dev, prod, staging, …); template suffixes like
`.env.j2`, `.env.template`, `.env.example` stay readable, `~/.pi/agent/auth.json`, `~/.ssh/**`, cloud
credential dirs (`~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`),
`~/.netrc`, `~/.vault-token`, `*.pem`/`*.key`/`*.p12`/`*.pfx`,
`**/credentials.json`, `**/service-account.json`. Notably **not** blanket
`node_modules/**` — whole tool trees are legitimate reading targets.

## Tests

```
node --test test/
```

Assert-based self-checks for pattern matching, bash classification, overlay
semantics, and the block-reason contract.

## Known limits

- Matching is case-sensitive (Linux semantics). `cat /X/SERVER.PEM` is not the
  same deny as `*.pem`.
- The bash layer tokenizes by whitespace and strips quotes; it is not a shell
  parser. Escaped paths, quote-spliced paths and exotic-but-real readers
  (`install -m`, `dd of=` variants beyond `if=`/`of=`) can evade it. The
  design deliberately accepts this: guard guards against accidents, not
  adversaries. For adversarial confinement use an OS sandbox (e.g. bubblewrap
  via pi-heimdall).
- `regex:` patterns are reserved syntax and currently reject the rule with a
  warning at load time (not implemented).

## Command tables

Bash-blocking decisions read `cmdRules` from `~/.pi/agent/pi-guard.json`
(pre-filled with the shipped template on first run; you own it after that):

```json
{
  "allowed": [
    { "cmd": "wc" },
    { "cmd": "grep", "opts": ["-q"] }
  ],
  "denied": [
    { "cmd": "cat" }, { "cmd": "xxd" }, { "cmd": "tee" }
  ]
}
```

- A denied-path command is checked **allowed → denied → unlisted**. `opts` is
  an any-of match on the statement's options (`grep -q` passes, plain `grep`
  is denied). Unlisted commands (`stat`, `python3`, …) pass — guard guards
  against accidents, so keep your table current; you are its means of
  correctness.
- Statements split on `|`, `;`, `&&`, `||`; each statement is analyzed
  separately. `cat secret | wc -l` still blocks (the `cat` statement is denied
  by itself) — pipes are not a bypass. The allowed meta path is
  `wc -l < /secrets/f` (no reader runs); a pipe into an allowed tool only
  works when both halves are clean, e.g. `grep '^key' cfg | wc -l` with `grep
  -q` not needed.

**Prefixes** — `prefixes` in the same file lists wrapper commands whose real
command follows them (`sudo`, `doas`, `pkexec`, `env`, `timeout`, …). The
shipped template includes a default set; classification skips them and judges
the command they wrap.

## Env redaction (bash output post-pass)

Bash tool **results** pass through a redaction filter before the model sees
them, so secrets echoed by commands never enter the transcript.

** bindings caught** — three shapes, one rule set:

- `NAME=value` (shell env, properties, yaml-ish)
- `"NAME": "value"` (JSON)
- `--name value` / `--name=value` — only when the flag name itself matches a
  rule (`--api-key sk-...`); generic flags like `--output` are untouched.

**Smart gate** — a binding whose *value* doesn't look secret-shaped (paths,
URLs, plain words, numbers) passes through untouched and is recorded in a
teaching notification instead. Prefixed tokens (`sk-`, `ghp_`, `npm_`,
`AKIA…`, JWTs), hex runs, UUIDs, base64 blobs, and mixed-class garbage≥12
chars are redacted. Set `behavior.redactSmartNonMatch: true` to also redact
secret-shaped values whose *name* matched nothing.

**Rules & knobs** — `envRules` array + `behavior.envRules` knobs in
`~/.pi/agent/pi-guard.json`. Rule schema: `{"regex": "...", "access":
"allow|redact", "ignoreCase": true|false|null}` — `access` defaults to
`redact` when absent, `ignoreCase` null/absent falls back to
`behavior.envRules.ignoreCase`. Bare strings are shorthand for redact:

```json
{
  "envRules": [
    "(\\b|_)(PASSWORD|PASSWD|PASSPHRASE)$|^PASSWORD$|^PASSWD$",
    "NPM_TOKEN"
  ],
  "behavior": {
    "envRules": {
      "enabled": true,
      "ignoreCase": true,
      "redactSmart": true,
      "redactSmartNonMatch": false
    },
    "pathRules": { "enabled": true, "defaults": true },
    "cmdRules": { "enabled": true, "defaults": false }
  }
}
```

Shipped regexes live in the repo template and are prefilled at bootstrap;
first-match wins, `allow` beats redact for that name.
`behavior.envRules.enabled: false` disables the entire pipeline; path and
cmd rules are unaffected.

Accepted env gaps: remote-echo interpolation (`$(...)`, backticks),
non-bash tools, and multi-line JSON/YAML payloads are not scanned; values
already echoed into the transcript before the first redaction stay there.
