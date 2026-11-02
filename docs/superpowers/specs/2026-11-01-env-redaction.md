# pi-guard — env redaction + config unification (pi-guard.json)

Date: 2026-11-01
Status: draft, awaiting approval
Brainstorm: per repo AGENTS.md — spec before implementation.

## Config unification (part of this change, breaking — pre-0.1)

All config lives in ONE user-owned file: `~/.pi/agent/pi-guard.json`.
Project-level file: `<project>/.pi/pi-guard.json`. Shipped defaults:
`pi-guard.json` in the repo template.

Schema: one `behavior` block, per-pipeline — the top-level `defaults`
block is gone; `defaults` now lives inside each pipeline as its
`defaults` key ("also merge the shipped rule table for this
pipeline?"):

```json
{
  "behavior":   {
    "pathRules": { "enabled": true,  "defaults": true  },
    "cmdRules":  { "enabled": true,  "defaults": false },
    "envRules":  { "enabled": true,  "defaults": true,
                   "ignoreCase": true,
                   "redactSmart": true, "redactSmartNonMatch": false }
  },
  "pathRules":  [ { "pattern": "**/.env*", "access": "deny", "reason": "..." } ],
  "envRules":   [ { "var": "NPM_TOKEN", "access": "allow"}] } ],
  "cmdRules":   { "allowed": [...], "denied": [...], "prefixes": [...] }
}
```

- All knobs at first glance: `behavior.<pipeline>.enabled` and
  `behavior.<pipeline>.defaults` are the highest-value pair, sitting
  side-by-side per pipeline. No separate top-level block to cross-
  reference; the pipeline you're looking at owns its own toggles.

- `pathRules` = today's `rules` (renamed; nothing else changes).
- `cmdRules` = today's `guard-cmds.json` content, merged into the file.
  Loaded like everything else: project (when consented) > user > shipped
  template table, with `behavior.cmdRules.defaults: true` required for merging
  the shipped table — the toggle is honored at every level, so a project
  may ship `cmdRules` for its own toolchain (narrowing or widening), the
  consent question is the authority gate, matching pathRules' trust
  model (a consented project can already allow secret paths; one trust
  decision, one meaning).
  Rule: if the winning `cmdRules` layer is
  absent/null/empty, we do NOT merge with the shipped template table
  unless `behavior.cmdRules.defaults: true`. Shipped default for this toggle:
  **false** (user must opt in to the shipped table; they own the
  command surface). `pathRules`/`envRules` defaults: **true**.
- Access on env rules: `allow` | `redact`. `deny` is invalid there
  (env rules never block commands; warn-and-skip malformed).
- Consent registry: `~/.pi/agent/pi-guard-projects.json` (was
  `guard-paths.json`). Same shape, rename only.

### First-run bootstrap

On first execution, when `~/.pi/agent/pi-guard.json` does not exist, the
extension writes it populated as:

- `pathRules: []`, `envRules: []` (empty arrays — user fills them; the
  shipped defaults still apply because `behavior.pathRules/envRules
  .defaults` default true),
- `cmdRules: { allowed: [...shipped...], denied: [...shipped...],
  prefixes: [...shipped...] }` — the ONLY pre-populated array, since
  command tables need explicit allowed/denied/prefixes to function,
- `behavior` only, written out explicitly so the file documents itself —
  highest-value knobs at first glance:
  `behavior: { "pathRules": { "enabled": true, "defaults": true },
               "cmdRules":  { "enabled": true, "defaults": false },
               "envRules":  { "enabled": true, "defaults": true,
                              "ignoreCase": true,
                              "redactSmart": true,
                              "redactSmartNonMatch": false } }`

Subsequent runs never rewrite the file (user owns it after bootstrap).

## Problem

The agent sees environment variables through many channels: `env`,
`printenv`, `node -e "console.log(process.env)"`, `sudo -V`-style dumps,
child-process output that echoes secret-bearing args. Two failure modes
today:

1. The path rules (`**/.env*`) block *reading the file*, but a live
   variable's *value* never touches a file — it leaks through output.
   `JEV_TOKEN` printed into a tool result is in the transcript forever.
2. Blanket blocking `env`/`printenv` breaks legitimate access: the model
   needs many non-secret env vars to do its job.

Heimdall's answer is value redaction, not channel blocking. pi-guard takes
the same position, minimal: **rule-based redaction of denied-named variable
bindings in bash tool output.** No command is ever blocked by an env rule;
env names only decide visibility of values.

## Design

Same 3-tier config model as path rules (project > user > shipped
defaults), same file. Env-rule `access` values: only `allow` or
`redact` — two states, no `deny`:

```json
{
  "envRules": [
    { "var": "NPM_TOKEN", "access": "allow", "reason": "needed for publish" },
    { "regex": ".*", "access": "redact" }
  ]
}
```

- `var` — extended glob on the variable name (same pattern language as
  paths; case-sensitive, names are conventional `UPPER_SNAKE`).
- `access`: only `allow` | (implicit redact via `redactSmart` or an
  env rule without `access` matching). No `deny` tier: env rules never
  block and never scrub existence — names themselves stay visible.
- Rule shorthand: `{ "regex": "(\\\\b|_)TOKEN$", "access": "redact" }` normal;
  a rule with `access: "allow"` always wins as written.
- First-match wins over the merged list; **no match at all = hard pass**
  for exact-name semantic, BUT the value still goes through the smart
  redactor when enabled (below).
- Overlay order: project > user > shipped defaults, first match wins —
  identical to path rules.
- `behavior.envRules.defaults: false` drops the shipped redact list, same as
  `behavior.pathRules.defaults` for paths.
- Blacklist mode falls out naturally: user sets
  `[{ var: "NPM_TOKEN", access: "allow" }, ... ,
  { var: "*", access: "redact" }]` — everything not allowlisted redacts.

### Shipped defaults (regex era — point-of-record is the repo `pi-guard.json`)

The shipped env rules are plain regexes living in the repo template
(prefilled at bootstrap); this section is descriptive, not normative.
Settled families include `(?i)(\b|_)(PASSWORD|PASSWD|PASSPHRASE)$`,
`(?i)(\b|_)CREDENTIALS?$`, and a suffix family covering
SECRET/TOKEN/API_?KEY/ACCESS_?KEY/KEY/SSH_KEY/VPN/WIREGUARD/OAUTH/JWT
plus SID$/CERTS?$/COOKIES?$ and ACCESS/SECRET_(KEY|ID). Deliberate
non-goals: no mid-name wildcards (`*_API*` deliberately does NOT match
`MY_API_URL` — an endpoint, not a secret), no `*_PRIVATE*`, `VAULT_*`,
or `NPM_*` (the settled zero-wildcard rewrite consciously dropped them;
`redactSmartNonMatch` remains the escape hatch by value shape).

**Pattern semantics — regex, anchored by the rule author:** names are
matched by the rule regex itself (`KEY$` will not hit `MY_API_URL`;
unanchored rules match anywhere, e.g. `CREDENTIAL$` variant). Value-shape
smart test is the safety
net for tricky names when `redactSmartNonMatch` is on.

**Case handling — pattern case-insensitive by default:** rule regexes
match case-INSENSITIVELY by default (per-rule `ignoreCase: true|false`
wins; null/absent falls back to `behavior.envRules.ignoreCase: true`).
Secrets don't have a case convention — miss-rate beats false-positive
cost here, and the value-shape test is the second gate.

**[SUPERSEDED by "§Pattern language (env rules) — implemented era"]**
Segment splitting below was the pre-regex era; names are matched by
rule regex directly now. Kept for design history only.

**Segment splitting — adapts to casing convention of the NAME:**
1. Detect shape: if the whole name is UPPER_SNAKE (`ID` runs, `_`
   separators, digits ok) → split on `_` (env-var convention).
2. If camelCase or PascalCase detected (≥2 lowercase-then-uppercase
   transitions, no `_`/`-`) → split at uppercase transitions with
   acronym grouping: runs of consecutive capitals stay one segment
   (`apiKey` → [api, key]; `AUTHToken` → [AUTH, Token];
   `MYApiKey` → [MY, Api, Key]; `AUTHKey` → [AUTH, Key]).
3. Else → split on `[-_. ]` boundaries (kebab, dotted, plain).
Mixed shapes (`AUTH_Token`, `my.api_key`) split on `_` (and other
boundaries) FIRST, then within each underscore-free chunk apply the
camel rule and group runs of consecutive capitals as ONE segment
(`AUTHToken` → [AUTH, Token]; acronym-safe: consecutive caps form a
word-unit, an uppercase transition only cuts at a caps→upper+lower
switch, so `MYApiKey` → [MY, Api, Key] and `AUTHKey` → [AUTH, Key]).
Then drop empty segments. Secret-bearing segment evaluation (trailing-half rule)
applies after splitting, identical for every shape.

So: JSON `apiKey` → segments [api, key] → trailing segment `key` hits
`*_KEY`; `MY_API_URL` → [MY, API, URL] → URL trailing, no match. One
split mechanism, three shape detectors, no per-format special cases.

Backed by an internet check of curated lists (gitleaks generic rules,
trufflehog's generic detector keywords `pass/access/auth/credential/
cred/secret/token/key`, Puliczek/awesome-list-of-secrets-in-
environment-variables). Highlights folded in above (none of the
concrete-name lists add a suffix family our globs miss — CI_* and
CI_JOB_* are covered by *_TOKEN/*_JWT; AZURE_* pairs by
*_SECRET/_PASSWORD; STRIPE/HEROKU/SENTRY/NGROK/TELEGRAM/VAULT/SAUCE by
*_KEY/*_TOKEN/*_AUTH_*/*_SECRET; *_ACCESS added for
DIGITALOCEAN_ACCESS_TOKEN / VULTR_ACCESS-style names). Deliberately
EXCLUDED from shipped list — too false-positive-prone (and, per the
segment rule above, would misgrab `_URL`/`_HOST`-style midnames), user
can add: `*USER*`, `*LOGIN*`, `*MAIL*`, `*HOST*`, `*URL*`,
`*ENDPOINT*`, `*ACCOUNT*`, `*CLIENT*` (IDs are identifiers, not
secrets).

then implicitly anything else is `allow` (no catch-all: absence of a match
= allow; users may add `{"var":"*","access":"redact"}` themselves to flip
to redact-by-default whitelist mode — decision point retained for user,
not hardcoded).

### Enforcement point

One post-pass on `bash` tool **results** only (file tools are already
covered by path rules; the read/write/edit outputs of file paths never
env-bind). Regex walk three binding shapes:

```
KV-style (shell env / properties): `=` separator
  /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s'"]+)/g

YAML-style: `:` separator (unquoted key, space after colon required
so time ratios like `10:30` and protocol colons don't bind):
  /\b([A-Za-z_][A-Za-z0-9_-]*)\s*:\s+("[^"]*"|'[^']*'|[^\s'"]+)/g

JSON-style:  "NAME": "value" | "NAME": value
  /"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*("(?:[^"\\]|\\.)*"|[\w./+=-]+)/g

Arg-style: --name value | --name=value  (only names in candidate set)
  /--([A-Za-z_][A-Za-z0-9_-]{2,})(?:\s+|\b=?)("[^"]*"|[\w./+=-]+)/g
```

`--arg-style` is deliberately name-list-gated: it only fires when the
flag name first-matches the same redact candidate set (e.g.
`--api-key sk-...`), never on generic flags like `--output`. JSON keys
match only the candidate set too (`"NPM_TOKEN": "npm_…"`);
JSON/style values keep their quotes so `<<redacted>>` is dropped in
quote-aware.

If the matched name first-matches a `redact` rule → replace the whole
binding with `NAME=<<redacted>>` (JSON: `"NAME": "<<redacted>>"`);
count hits, `ui.notify` once per call
("n env var binding(s) redacted"), teaching-style note in the reason
string on the first hit: values in transcript are permanent.

### File map (post-rename)

- `~/.pi/agent/pi-guard.json` — global config (behavior + pathRules +
  envRules + cmdRules; cmdRules prefilled at bootstrap).
- `~/.pi/agent/pi-guard-projects.json` — generated consent registry
  (was guard-paths.json): ONLY the allowed/denied path decisions the
  user explicitly accepted. Renamed from guard-paths.json; on first
  load, an existing guard-paths.json is migrated once (rename, content
  unchanged).
- Legacy `guard.json` (user path rules), `guard-cmds.json` (cmd
  tables), repo-template `guard.json` are dead post-unification;
  leftover files in AGENT_DIR are ignored (cleanup manual).

### Env rule schema — final

```json
"envRules": [
  "(\\\\b|_)(PASSWORD)$",                       // bare string = redact (default)
  "(\\\\b|_)TOKEN$",                           // same, all redact rules ship shorthand
  { "regex": "NPM_TOKEN", "access": "allow", "ignoreCase": false } // object only to override
]
```

- `regex` is the field name (legacy `var` tolerated at read).
- `ignoreCase: null`/absent → falls back to `behavior.envRules.ignoreCase`;
  boolean per-rule wins.
- Bare-string shorthand = `access: "redact"` (env default).
- Legacy glob examples in earlier sections read as regex now.

### Pattern language (env rules) — implemented era

`var` is a **raw regular expression** (not glob) matched with
`new RegExp(pattern, ignoreCase ? 'i' : '')`. Conventions:

- anchor suffixes with `$`: `(\\b|_)(SECRET|TOKEN|KEY|...)$`
- the `(\\b|_)` boundary prelude replaces glob `*`; `[A-Z0-9_]` names
  mean `\\b` misses `_`-joined midnames, hence the prelude
- midname coverage uses an unanchored alternative, e.g.
  `(\\b|_)ACCESS_?KEY` hits `S3_ACCESS_KEY_ID`
- catchall is `.*` (regex); malformed patterns warn-and-skip

Shipped env rules live in the repo template `pi-guard.json`
(`envRules` array — same file as pathRules; read at bootstrap and by
  tests), not in code consts.

### Master switches (behavior.<pipeline>.enabled, all shipped true)

- `behavior.envRules.enabled: false` disables **all** env-value
  redaction — name rules, smart gate, non-match net, everything — while
  path and cmd rules stay fully active. One knob for dev pipelines that
  juggle generated short-lived tokens that rotate hourly: masking those
  makes logs harder to debug for zero security benefit.
- `behavior.cmdRules.enabled: false` disables the smart reader/writer
  filter and makes every bash command that touches a denied path **deny
  outright** — no allowed/unlisted tables consulted. Coarse but
  predictable: path match = block.
- `behavior.pathRules.enabled: false` disables path matching entirely.
  Combination matrix:
  - path disabled + cmd disabled: nothing is guarded — guard is idle
    (warn at load so the user notices). This is also what people get who
    only wanted path-based deny without tables: they should set
    pathRules.enabled: true + cmdRules.enabled: false instead.
  - path disabled + cmd enabled: **no-op** — the cmd smart filter only
    escalates/absolves paths that matched; nothing to evaluate
    (documented, only a loading warn helps).
  - cmd disabled + path enabled: every denied-path touch denies with
    the teaching reason, no table nuance.


### Value-shaping knobs — exact semantics

- `behavior.envRules.redactSmart: true` (shipped) — gates NAME-MATCHED
  redactions:
  - `false` → name matched a redact rule ⇒ redact. Name-only; value
    never inspected (strongest; will mangle values like
    `AUTH_DEBUG=true`).
  - `true` → name-match ⇒ redact only if the value passes the
    secret-shaped test. Steer-clear shapes (paths `/usr/bin/...`, `~/x`,
    `./foo`, numbers, short plain words, URLs, ordinary single words)
    block redaction; ≥3 char classes in ≥12-char runs or
    base64/uuid/jwt-ish shapes confirm it. Confirmation fails ⇒ value
    passes + per-name teach-notify ("loosen the rule or enable
    behavior.envRules.redactSmartNonMatch").
- `behavior.envRules.redactSmartNonMatch: false` (shipped) — for names that did NOT
  match any envRule:
  - `false` (default) → unmatched names pass untouched, exactly like
    cmds on unlisted paths.
  - `true` → run the same secret-shaped test on unmatched names;
    secret-shaped value ⇒ redact even with no rule — the catch-all net
    for a token var nobody remembered to glob.
- Knob interplay: `redactSmartNonMatch` is inert when `redactSmart: false`
  (non-match + no smart testing ⇒ values never inspected); all three
  knobs are inert when `behavior.envRules.enabled: false`.
- Pipeline safety unchanged: steer-clear shapes pass always; explicit
  `allow` rules always win over every knob.

Cheap heuristics, predictable, no entropy scoring library — class mix +
length-run shape test only.

Not covered (accepted gaps, stated in README like the path-rule gaps):
values interpolated into *shell-level* arguments that get echoed by a
remote host (`ssh host echo $TOKEN` — the remote echo never passes
through our post-pass), non-bash tools that emit env content, and
multi-line JSON/YAML contexts where `=` isn't used. These need a
parse-the-world pass; not invited.

## Out of scope

- value entropy detection is in (as `redactSmart` gate +
  `redactSmartNonMatch` net, shipped defaults as documented; heuristics
  only, no scoring lib — revisit if false-positive rate on normal
  output becomes annoying).

## Tests

- redacts `*_KEY`-name bindings in a multi-line `env`-like output
- `behavior.envRules.enabled: false` disables all env redaction; pathRules/cmdRules unaffected
- `behavior.cmdRules.enabled: false` + denied-path bash touch = outright deny (no tables)
- `behavior.pathRules.enabled: false` + cmd enabled = documented no-op
- passes untouched values for non-matching names (SmartNonMatch off)
- `redactSmart`-family knobs apply only when `behavior.envRules.enabled: true`
- JSON-key shapes: `apiKey` in a `"apiKey": "sk-…"` result → redacted (camel split + ignoreCase)
- per-rule `"ignoreCase": false` makes that one rule case-sensitive
- `redactSmart: false` → name-match redacts regardless of value shape
- `redactSmart: true` (default) → name-match redacts only secret-shaped values
- name-match with plain-looking value passes value, notifies user
- `redactSmartNonMatch: true` → unmatched names with secret-shaped values redact
- `redactSmartNonMatch` inert when `redactSmart: false`
- user `allow` override beats all of the above
- `{"var":"*","access":"redact"}` flips default visibility
Test bullets:
- shipped env rules arrive by bootstrap prefill (population always happens); `behavior.envRules.defaults: false` only stops later template re-merge, not presence
- malformed env rules (non-string var) warn-and-skip
- notify once per text block with the hit count (multi-block results may warn repeatedly; teaching note is attached to the result reason)
