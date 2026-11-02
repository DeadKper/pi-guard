import { redactBindings, type EnvRule, type EnvBehavior } from "./env-rules.ts";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";

export type EnvConfig = { rules: EnvRule[]; behavior: EnvBehavior };

export type RedactionResult = ReturnType<typeof redactBindings>;

export function redactBashResult(content: string, cfg: EnvConfig, notify: (m: string, lvl?: string) => void): string {
  const res = redactBindings(content, cfg.rules, cfg.behavior);
  if (res.notifiedNames.length > 0) {
    // teaching notify: these had secret-looking NAMES but passed the shape test
    notify(
      `guard: ${res.notifiedNames.join(", ")} bound plausible-secret-named values that passed the shape filter — verify they are safe to keep in the transcript`,
      "warning"
    );
  }
  if (res.hits > 0) notify(`guard: redacted ${res.hits} env binding(s) in bash output (values do not belong in the transcript)`, "info");
  return res.text;
}


// ---------- unified config (pi-guard.json — the ONE rule source) ----------

export type UnifiedBehavior = {
  pathRules: { enabled: boolean; defaults: boolean };
  cmdRules: { enabled: boolean; defaults: boolean };
  envRules: { enabled: boolean; defaults: boolean; ignoreCase: boolean; redactSmart: boolean; redactSmartNonMatch: boolean };
};

// All defaults live in the repo pi-guard.json template (behavior section);
// nothing hardcoded here.

function readTemplateBehavior(templateFile?: string): UnifiedBehavior {
  const def: UnifiedBehavior = { pathRules: { enabled: true, defaults: true }, cmdRules: { enabled: false, defaults: false }, envRules: { enabled: true, defaults: true, ignoreCase: true, redactSmart: true, redactSmartNonMatch: false } };
  if (!templateFile || !existsSync(templateFile)) return def;
  try {
    const b = JSON.parse(readFileSync(templateFile, "utf8"))?.behavior;
    return b ?? def;
  } catch { return def; }
}

// Reads ~/.pi/agent/pi-guard.json behavior section, defaulting to shipped.
// There are no in-code shipped rules: defaults were pre-filled into the
// user's file at bootstrap and live there from then on.
export function loadUnified(file: string, templateFile?: string): UnifiedBehavior {
  const out: UnifiedBehavior = readTemplateBehavior(templateFile);
  if (!existsSync(file)) return out;
  let obj: any;
  try { obj = JSON.parse(readFileSync(file, "utf8")); } catch { return out; }
  const b = obj?.behavior;
  for (const key of ["pathRules", "cmdRules", "envRules"] as const) {
    const src = b?.[key];
    if (src && typeof src === "object") {
      if (typeof src.enabled === "boolean") (out[key] as any).enabled = src.enabled;
      if (typeof src.defaults === "boolean") (out[key] as any).defaults = src.defaults;
      for (const k of ["ignoreCase", "redactSmart", "redactSmartNonMatch"]) {
        if (typeof src[k] === "boolean") (out[key] as any)[k] = src[k];
      }
    }
  }
  return out;
}

// Unified env-rules read: top-level envRules array is the only rule source.
// Shipped defaults are ALREADY inside the file (bootstrap pre-filled them);
// user edits rule content there. [] = nothing guarded.
export function loadEnvUnified(file: string, behavior: UnifiedBehavior, projectFile?: string): EnvConfig {
  let obj: any;
  try { obj = JSON.parse(readFileSync(file, "utf8")); } catch { return { rules: [], behavior: behaviorFromUnified(behavior) }; }
  const user = Array.isArray(obj?.envRules) ? obj.envRules : [];
  const withProject = projectFile && existsSync(projectFile)
    ? (() => { let p: any; try { p = JSON.parse(readFileSync(projectFile, "utf8")); } catch { return user; }
        return Array.isArray(p?.envRules) ? [...p.envRules, ...user] : user; })()
    : user;
  return { rules: withProject, behavior: behaviorFromUnified(behavior) };
}

function behaviorFromUnified(u: UnifiedBehavior): EnvBehavior {
  return {
    pathRulesEnabled: u.pathRules.enabled,
    cmdRulesEnabled: u.cmdRules.enabled,
    envRulesEnabled: u.envRules.enabled,
    ignoreCase: u.envRules.ignoreCase,
    redactSmart: u.envRules.redactSmart,
    redactSmartNonMatch: u.envRules.redactSmartNonMatch,
  };
}

// First-run bootstrap: creates the unified file pre-filled with shipped
// cmd tables and shipped env regex rules (pathRules stays [] — path defaults
// come from path-rule defaults merging in config.ts, which has richer layered
// semantics). Idempotent; never rewrites after it exists.
export function bootstrapUnified(
  file: string,
  repoTemplate?: string,
  seed?: { cmdRules?: CmdTableSeed; envRules?: EnvRule[] }
): boolean {
  if (existsSync(file)) return false;
  try {
    let tpl: any = null;
    try { tpl = repoTemplate ? JSON.parse(readFileSync(repoTemplate, "utf8")) : null; } catch { /* no template */ }
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({
      behavior: tpl?.behavior ?? readTemplateBehavior(repoTemplate),
      pathRules: [],
      // seed from the template itself; explicit seed args only for tests
      envRules: seed?.envRules ?? tpl?.envRules ?? [],
      cmdRules: seed?.cmdRules ?? ('allowed' in (tpl?.cmdRules ?? {}) ? tpl?.cmdRules : { allowed: [], denied: [] }),
    }, null, 2) + "\n");
    return true;
  } catch { return false; }
}
