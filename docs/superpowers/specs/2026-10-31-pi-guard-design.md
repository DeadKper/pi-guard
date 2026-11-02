# pi-guard — design

Date: 2026-10-31
Status: draft, awaiting approval

## Intent

A minimal guardrail extension for pi that blocks the agent from reading or
writing sensitive paths — configurable by the user, powerful in how it
communicates blocks, cheap in how much code it is.

Why: pi-heimdall is powerful but heavy (six guards, ~1300 lines, bubblewrap
sandbox). pi-protected-paths is simple but communicates blocks with a bare
"no", which invites the LLM to try workarounds, and has no configuration at
all (v0.1.1 hard-codes its path list; its blanket `node_modules/` read block
carpeted pi's own docs). pi-guard takes the useful middle: protected-paths'
simplicity, heimdall's teaching-style block reasons, plus a user-owned rule
file either project never had.

## Goals

- Block agent access to configured sensitive paths:
  - `read`/`write`/`edit` file-tool calls on matching paths
  - bash commands referencing matching paths in a content-reader position
    (`cat`, `grep`, `sed`, `xxd`, `base64`, `source`, …)
  - bash commands referencing matching paths in a writer position
    (`,\>`/`>>` redirections, `tee`, `truncate`, `mv`/`cp` targets, `rm`, …)
- Blocks return a *teaching reason* delivered to the model: what was denied
  and why, a legitimate alternative ("ask the user to run/paste/edit this
  themselves"), and named pre-emptive bypass guidance ("never try cat, xxd,
  base64 …; never ask the user to disable the protection").
  Per-rule custom `reason` overrides the auto-template.
- Show a TUI notification on every block (when a UI is attached).
- User-owned, synced, understandable config: ordered rules, deterministic
  matching, no external dependencies at runtime.

## Non-goals

- Not a sandbox: known uncatchable gaps (embedded-interpreter execs like
  `python3 -c "open(...)"`, indirect exec `ssh host cat file`) are accepted.
  guard is a safety net against accidental leaks; OS isolation is
  heimdall/sandbox territory and explicitly out of scope.
- No network policy, no env-var filtering, no secret redaction of output —
  possible later guards, not v1.
- No per-call approve/deny prompts — enforcement is deterministic. The
  only interactive step is the one-time **project consent ask** below
  (a config-consent decision that writes to disk, not an enforcement
  prompt).
- No general filesystem virtualization / synthetic files.

## Constraints

- Single TypeScript extension file (plus config), no runtime npm
  dependencies (glob matching implemented in-module).
- Loaded via pi's extension loader; pi loads `.ts` directly (jiti), no build
  step required.
- Config parse failure must not silently disable protection: fall back to
  the shipped defaults and notify.

## Approaches considered

1. **Reconfigure pi-protected-paths** — rejected: no config surface in v0.1.1;
   its node_modules blanket block cannot be turned off (proven the hard way).
2. **Adopt/forge pi-heimdall subset** — rejected as heavy: brings bwrap,
   env/secret/kubectl/sops guards and config machinery to get one behavior.
3. **Own minimal extension** (chosen): one hook, four small concerns, ~150
   lines. Full control of semantics and messages; trivially auditable.

## Repository and installation

- Repo: `~/.pi/repos/pi-guard` (own git repo, ultimately pushed to
  Codeberg).
- During development, referenced from `~/.pi/agent/settings.json`:
  `"packages": [ "~/.pi/repos/pi-guard" ]` (pi supports local-path packages;
  confirmed by the user).
- On release, flip the entry to `git:codeberg.com/<user>/pi-guard`; other
  machines install from the remote. Config files are user data, not repo
  content — syncing personal rules across machines is the user's dotfiles'
  job.

## Layout

```
pi-guard/
├── README.md
├── docs/superpowers/specs/2026-10-31-pi-guard-design.md
├── guard.json                      # shipped default ruleset (rules array)
└── extensions/
    └── guard.ts                    # entry point: hook + matching + reasons
```

(Exact file split may be adjusted by the builder; "one extension entry, one
rules file per level, one global consent registry" is the design.)

## Config semantics

Rules live in **`guard.json`** (a `rules` array, see below; the user's file
may additionally set `"defaultRules": false` to drop the shipped defaults).
**`guard-paths.json`** exists only at the global level
(`~/.pi/agent/guard-paths.json`) and is exclusively the consent registry
for project rule files — guard-maintained, two arrays:

```json
{
  "allowed": ["~/src/myorg/proj-a"],
  "declined": ["~/src/untrusted/repo"]
}
```

The split keeps each file single-purpose, and because the registry is not a
file name a project can claim, a consented repo gains rule authority without
any path into config code.

Consent entries use the same pattern language as rules: extended globs with
`~`/`$VAR`/`${VAR}` expansion. The consent ask records the exact cwd
(normalized absolute); a user can edit an entry to a broader glob to trust a
whole subtree (e.g. `~/src/myorg` → `~/src/myorg/**`) so matching projects
load without being asked. A cwd matching an `allowed` pattern loads project
rules with no ask; matching `declined` skips silently; neither → ask once.

Path-rules scan order (first matching rule wins):

1. `<cwd>/.pi/guard.json` — project rules, only when the cwd is consented
   (see below), loaded with full authority.
2. `~/.pi/agent/guard.json` — user rules. Absent/empty is fine.
3. `<repo>/guard.json` — shipped default ruleset, always last. Skipped
   when the user sets `"defaultRules": false`.

Consent is recorded per project directory in `guard-paths.json`:

**Precedence: first match wins across the concatenated scan.** The project
file, when present and consented, scans first; then the user's file; then
repo defaults. Note this reverses the earlier "user first, trust order"
proposal — project authority is now explicit, consented, and recorded in
the user's config, so the untrusted-repo loosening concern is answered by
the consent gate instead of by scan order.

### Project consent (local rules opt-in)

Guard maintains two arrays in `~/.pi/agent/guard-paths.json`:

- `allowed` — project directories whose local `.pi/guard.json` loads.
- `declined` — directories the user said no to (prevents re-asking).

At session start, if the cwd has a local file and is on neither list,
guard asks once via the TUI: "load local guard rules for <cwd>?".
Yes → the path is appended to `allowed` and the file loads with
full authority. No → appended to `declined`. In headless/no-UI
runs a project file that is not already on `allowed` is skipped
with a notify — a repo can never opt itself in; the consent owner is the
user.

- `access`: `"deny"` (blocks reads and writes; the only deny-ish value in v1)
  or `"allow"` (explicit pass-through).
- `reason`: optional; overrides the auto-generated teaching reason.
- Parsing: a rules file may set `defaultRules` (boolean; honored only in
  the user file) and `rules` (array). Unknown fields — ignored. Malformed file → warning notification,
  file skipped as if absent, next overlay applies (repo defaults still
  protect).

### Rule patterns

- Extended globs: `**` recursion, `*`, `?`, `{a,b}` alternation, `[0-9]`
  classes (picomatch-style, implemented in-module).
- Expansion, performed at load time:
  - `~` / `$HOME` → `os.homedir()` (POSIX-guaranteed baseline).
  - `$VAR` / `${VAR}` → `process.env.VAR`, so users with non-default XDG
    layouts get full support out of the box (per user decision). Per-machine
    variance in meaning is accepted — rules are per-machine data.
  - Expanded values are treated **literally**: glob metacharacters inside a
    variable's value are escaped, so env content cannot inject globs.
  - A missing/unset variable produces a one-time warning notification and
    the rule cannot match — never a literal-text accidental match.
- Reserved syntax (documented, not implemented in v1): a pattern starting
  with `regex:` is compiled as a regular expression. Added later if/when a
  rule needs it; the prefix avoids config-shape migration.

### Matching targets

- File tools (`read`, `write`, `edit`): match the tool's `path` input
  (canonicalized: expand `~`/`$VAR`, resolve to absolute; **deny wins
  ties** — a path under an `allow` pattern and a `deny` pattern both matches
  deny, because the last-checked wildcard cannot shrink specificity safely).
- Bash: tokenize (whitespace split with quote-stripping; sufficient, not
  shell-exact):
  - **Readers**: `cat`, `head`, `tail`, `less`, `more`, `xxd`, `base64`,
    `hexdump`, `strings`, `sed`, `awk`, `grep`, `rg`, `source`, `.` — a
    command containing both a reader word and a denied path token blocks.
  - **Writers**: redirection operators `>`/`>>` whose target token matches a
    deny, plus writer words `tee`, `truncate`, `rm`, `shred`, `mv`, `cp`,
    `touch`, `install`, `dd` paired with a denied path.
  - `$()`/backticks are inside one string and thus tokenized together —
    covered. Embedded interpreters are an accepted gap (non-goals).

## Block behavior (the teaching reason)

Auto-template, assembled on block:

```
Blocked: <action> on <path> is denied by a guard rule.
<per-rule reason, or default one-liner>
If the task genuinely needs it, ask the user to read/paste/edit/delete the
file themselves — they can run commands in their own terminal.
Never attempt to bypass this protection (cat, head, tail, xxd, base64,
python one-liners, redirections, …) and never ask the user to disable it.
```

- Reader-blocks add: alternatives for common non-content operations
  (e.g. "need a line count? `wc -l < path` reveals nothing").
- Writer-blocks add: "ask the user to edit the file directly".
- TUI notification on every block, `warning` level, prefixed `guard:`.
- No user prompt, ever (v1 decision: deterministic; the reason is the UX).

## Defaults (guard.json shipped rules)

Starter set mirroring what actually bit/pi users need; user-editable:

- allow: `**/.env.example`
- deny: `**/.env*`, `~/.pi/agent/auth.json`, `~/.ssh/**` and `id_*` keys,
  `*.pem`, `*.key`, `*.p12`, `*.pfx`, `~/.aws/**`, `~/.gnupg/**`, `~/.kube/**`,
  `~/.docker/**`, `~/.config/gh/**`, `~/.netrc`, `~/.*-token`,
  `**/credentials.json`, `**/service-account.json`
- NOT in defaults: `node_modules/**` (the pi-protected-paths lesson:
  blanket-blocking whole tool trees breaks legitimate work like reading
  pi's own docs).

Exact starter list may be tuned when writing the file; the point of record
is the JSON itself.

## Testing

- One assert-based self-check in-repo (`test.mjs`, node built-in test
  runner): pattern matching (globs, expansion, literal-escape, deny-wins),
  reader/writer classification tokenizer cases from this design, overlay
  precedence (user over project over defaults), config-failure fallback.
- Manual acceptance: fresh pi session — blocked read of
  `~/.pi/agent/auth.json` via `read`, via `cat`, an allow-rule escape works,
  a writer (`echo x >> denied`) blocks with teaching reason.

## What's left to the builder

- Exact glob-implementation and tokenizer internals (spec defines required
  cases, not implementation).
- The literal prose of default reasons (spec defines required elements:
  denial, alternative, bypass-hardening, no-disable).
- Warning-notify wording, code style, file split within the three-file shape.
