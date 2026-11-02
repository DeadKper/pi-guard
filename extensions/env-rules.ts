/**
 * pi-guard — env value redaction core.
 *
 * Pure functions: name segment splitting, rule matching, secret-shape test,
 * and the bash-output post-pass. No pi imports — fully unit-testable.
 * Spec: docs/superpowers/specs/2026-11-01-env-redaction.md
 */

// ---------- shipped default rules (merged when behavior.envRules.defaults) ----------
// Patterns are plain JS regex against the NAME ('i' flag per ignoreCase).
// Boundary style for all-defaults: `(\\b|_)KEYWORD$` — underscore counts as a
// boundary (MY_PASSWORD hits), plain \b alone misses snake_case words.
// Anchors are the author's; forms: (\b|_)X$ suffix, X_]…-prefix, bare X term.



// ---------- name segmentation (spec: three shape detectors, one splitter) ----------

/**
 * Split a variable/JSON-key name into word segments, adapting to its casing
 * convention. Returns segments without empties.
 *
 * 1. UPPER_SNAKE → split on `_`.
 * 2. camel/Pascal (lower→upper transitions, no separators) → split at
 *    caps→lower switches with acronym grouping (consecutive caps stay one).
 * 3. else → split on [-_. ] boundaries.
 * Mixed: boundary-split first, then camel-rule inside each chunk.
 */
export function splitNameSegments(name: string): string[] {
  if (!name) return [];

  const hasSep = /[-_. ]/.test(name);
  const isScreaming = /^[A-Z0-9_]+$/.test(name.replace(/[-_.]/g, "_"));

  // Pure UPPER_SNAKE: split on _ (and normalize other seps away)
  if (isScreaming) {
    return name.split(/[-_. ]+/).filter(Boolean);
  }

  // Chunk on separators first, then apply camel rule inside chunks.
  const chunks = name.split(/([-_. ]+)/).filter((c) => c && !/[-_. ]/.test(c));
  const segments: string[] = [];
  for (const chunk of chunks) {
    segments.push(...splitCamel(chunk));
  }
  if (segments.length > 0) return segments;

  // No separators, no camel transitions (single word like "production")
  return chunks.filter(Boolean);
}

/**
 * Camel splitter with acronym grouping: a run of consecutive capitals is ONE
 * segment; cut at the capital that starts a caps→lower word.
 * `AUTHToken` → AUTH, Token. `MYApiKey` → MY, Api, Key. `apiKey` → api, key.
 */
function splitCamel(chunk: string): string[] {
  if (!chunk) return [];
  const out: string[] = [];
  let cur = chunk[0];
  for (let i = 1; i < chunk.length; i++) {
    const c = chunk[i];
    const next = chunk[i + 1];
    const cStartsWord = /[A-Z]/.test(c) && (!next || /[a-z]/.test(next));
    const prevWasWord = /[a-z0-9]/.test(cur[cur.length - 1]);
    // In a pure-caps chunk every letter is caps: no lowercase word ever starts,
    // and `!next` on the last cap must NOT cut (acronym integrity).
    const pureCapsChunk = /^[A-Z0-9]+$/.test(chunk);
    if (!pureCapsChunk && cStartsWord && (prevWasWord || cur.length > 1)) {
      out.push(cur); cur = c;
    } else {
      cur += c;
    }
  }
  if (cur) out.push(cur);
  // camelCase names (chunk starts lowercase): normalize word-initial-cap
  // segments to lowercase (apiKey → [api, key]); PascalCase/acronyms keep caps.
  if (/^[a-z]/.test(chunk)) return out.map((s) => s.toLowerCase());
  return out;
}

// ---------- rule matching (regex rules) ----------

export interface EnvRule {
  regex: string; // spec field name; legacy `var` still accepted
  access: "allow" | "redact";
  reason?: string;
  ignoreCase?: boolean | null; // null/absent = behavior envRules.ignoreCase
}

/**
 * First-match over a merged rule list. Returns null when nothing matches.
 * Rules are regex strings (JS RegExp, 'i' flag from ignoreCase). Malformed
 * rules (non-string var / bad access / invalid regex) are skipped.
 */
export function firstMatch(
  name: string,
  rules: EnvRule[],
  ignoreCaseDefault = true
): EnvRule | null {
  for (const raw of rules) {
    // shorthand: bare string regex = redact (env default access)
    const r: any = typeof raw === "string" ? { regex: raw, access: "redact" } : raw;
    const pattern = typeof r?.regex === "string" && r.regex.length > 0 ? r.regex : r?.var;
    if (typeof pattern !== "string" || pattern.length === 0) continue;
    if (r.access !== "allow" && r.access !== "redact") continue;
    const ic = r.ignoreCase === null || r.ignoreCase === undefined ? ignoreCaseDefault : r.ignoreCase;
    try {
      if (new RegExp(pattern, ic ? "i" : "").test(name)) return { ...r, regex: pattern };
    } catch {
      // invalid regex rule: skip silently (loader warns at load time)
    }
  }
  return null;
}

// ---------- secret-shape test (cheap deterministic heuristics) ----------

/**
 * Value looks secret-shaped? Steer-clear shapes (paths, numbers, short plain
 * words, URLs) return false; ≥3 char classes in a ≥12-char run or
 * base64/jwt/uuid/prefixed-token shapes return true. No entropy lib.
 */
export function secretShaped(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < 8) return false;

  // steer-clear: paths, urls, plain words, numbers — but NEVER a known token
  // prefix (sk-/ghp_/etc. are unconditionally secret-shaped, checked first)
  if (/^(sk|pk|rk|npm_|ghp_|gho_|ghu_|ghs_|ghr_|xox[bpas]|AKIA|AIza|SG\.|sk-ant)/.test(v)) return true;
  if (/^(\/|~\/|\.{1,2}\/|https?:\/\/|ftp:\/\/)/.test(v)) return false;
  if (/^\d+$/.test(v)) return false;
  if (/^[A-Za-z][A-Za-z0-9_-]*$/.test(v) && !/[A-Z].*[0-9]|[0-9].*[A-Z]/.test(v) && v.length < 24) {
    // plain word or hyphenated word with no digit mixes — likely not secret
    return false;
  }

  // prefixed tokens already handled above (moved before steer-clear so
  // sk-abc123 isn't misjudged "plain word" by the <24-char guard)

  // jwt
  if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(v)) return true;

  // hex run
  if (/^[a-fA-F0-9]{32,}$/.test(v)) return true;

  // base64-ish with padding
  if (/^[A-Za-z0-9+/]{16,}={0,2}$/.test(v) || /^[A-Za-z0-9_-]{16,}$/.test(v)) {
    // long alnum blob: needs ≥3 char classes across ≥12 chars
    if (charClasses(v) >= 3 && longestRun(v) >= 12) return true;
    if (v.length >= 20 && charClasses(v) >= 2) return true;
  }

  // uuid
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return true;

  // general: ≥3 classes in ≥12-char run
  return charClasses(v) >= 3 && longestRun(v) >= 12;
}

function charClasses(s: string): number {
  let n = 0;
  if (/[a-z]/.test(s)) n++;
  if (/[A-Z]/.test(s)) n++;
  if (/[0-9]/.test(s)) n++;
  if (/[^A-Za-z0-9]/.test(s)) n++;
  return n;
}

function longestRun(s: string): number {
  // max length-run of non-space tokens
  const parts = s.split(/\s+/);
  return Math.max(...parts.map((p) => p.length), 0);
}

// ---------- the bash-output post-pass ----------

export interface EnvBehavior {
  pathRulesEnabled: boolean;
  cmdRulesEnabled: boolean;
  envRulesEnabled: boolean;
  ignoreCase: boolean;
  redactSmart: boolean;
  redactSmartNonMatch: boolean;
}

export interface RedactResult {
  text: string;
  hits: number;
  notifiedNames: string[];
}

/**
 * Walk bash tool RESULT text for env binding shapes (KV=`=`, YAML=`: `,
 * JSON=`"K": v`, arg-style `--name value|value`) and redact matching
 * bindings. Never blocks; count-only.
 */
export function redactBindings(
  text: string,
  rules: EnvRule[],
  behavior: EnvBehavior
): RedactResult {
  const out: RedactResult = { text, hits: 0, notifiedNames: [] };
  if (!behavior.envRulesEnabled || !text) return out;

  // clean up: the dead closure framework above is replaced by decideFor below

  // We implement per shape with regex callbacks operating on a working copy.
  let workText = out.text;

  // KV-style: NAME="value" | NAME='v' | NAME=v
  workText = workText.replace(
    /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s'"]+)/g,
    (m, name, value) => {
      const decide = decideFor(name, value, rules, behavior);
      if (decide === "redact") { out.hits++; return `${name}=${"«"}redacted${"»"}`.replace("«", "<<").replace("»", ">>"); }
      if (decide === "notify") { if (!out.notifiedNames.includes(name)) out.notifiedNames.push(name); }
      return m;
    }
  );

  // YAML-style: NAME: value (requires space after colon)
  workText = workText.replace(
    /\b([A-Za-z_][A-Za-z0-9_-]*)\s*:\s+("[^"]*"|'[^']*'|[^\s'"]+)/g,
    (m, name, value) => {
      const decide = decideFor(name, value, rules, behavior);
      if (decide === "redact") { out.hits++; return `${name}: <<redacted>>`; }
      if (decide === "notify") { if (!out.notifiedNames.includes(name)) out.notifiedNames.push(name); }
      return m;
    }
  );

  // JSON-style: "NAME": "value" | "NAME": unquoted
  workText = workText.replace(
    /"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*("(?:[^"\\]|\\.)*"|[A-Za-z0-9_./+=-]+)/g,
    (m, name, value) => {
      const decide = decideFor(name, value, rules, behavior);
      if (decide === "redact") {
        out.hits++;
        const isQuoted = value.startsWith('"');
        return isQuoted ? `"${name}": "<<redacted>>"` : `"${name}": <<redacted>>`;
      }
      if (decide === "notify") { if (!out.notifiedNames.includes(name)) out.notifiedNames.push(name); }
      return m;
    }
  );

  // Arg-style: --name value | --name=value (name gated on candidate set)
  workText = workText.replace(
    /--([A-Za-z_][A-Za-z0-9_-]{2,})(\s+|=)("[^"]*"|[A-Za-z0-9_./+=-]+)/g,
    (m, rawName, sep, value) => {
      // dashes→underscores for the name evaluation (api-key → api_key segments)
      const name = rawName.replace(/-/g, "_").toUpperCase();
      const candidate =
        firstMatch(name, rules, behavior.ignoreCase) !== null ||
        (behavior.redactSmartNonMatch && secretShaped(value));
      if (!candidate) return m;
      const decide = decideFor(name, value, rules, behavior);
      if (decide === "redact") { out.hits++; return `--${rawName}${sep}<<redacted>>`; }
      if (decide === "notify") { if (!out.notifiedNames.includes(name)) out.notifiedNames.push(name); }
      return m;
    }
  );

  out.text = workText;
  return out;
}

/** Decide action for a binding: "redact" | "pass" | "notify" (pass + teach). */
function decideFor(
  name: string,
  value: string,
  rules: EnvRule[],
  behavior: EnvBehavior
): "redact" | "pass" | "notify" {
  const rule = firstMatch(name, rules, behavior.ignoreCase);
  if (rule?.access === "allow") return "pass";

  const nameMatched = rule?.access === "redact";
  const netApplies = !rule && behavior.redactSmartNonMatch;

  if (!nameMatched && !netApplies) return "pass"; // unmatched, net off → untouched

  if (!behavior.redactSmart) {
    // spec: redactSmartNonMatch is inert when redactSmart:false — the net
    // never fires without smart testing; only direct name rules blind.
    return nameMatched ? "redact" : "pass";
  }
  // smart on: shape test
  if (secretShaped(value)) return "redact";
  return nameMatched ? "notify" : "pass"; // net-only: quiet pass
}
