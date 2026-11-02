// ponytail: config = read 3 layers in trust order + one consent ask; nothing clever.
import { readFileSync, existsSync, writeFileSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import { matchPath, expandPattern } from "./patterns.ts";
import { copyFileSync } from "node:fs";
export type Rule = { pattern: string; access: "allow" | "deny"; reason?: string };
type Registry = { allowed: string[]; declined: string[] };

function readJson(file: string): any | null {
	if (!existsSync(file)) return null;
	try {
		return JSON.parse(readFileSync(file, "utf8"));
	} catch {
		return undefined; // malformed
	}
}

function projectRuleObject(raw: any): any {
	if (raw === null || raw === undefined) return raw;
	if (Array.isArray(raw)) return raw;
	if (Array.isArray(raw.pathRules)) return raw.pathRules; // README-documented project shape
	return raw; // legacy {rules:[...]} decoded inside validRules
}

function validRules(obj: any, file: string, notify: (m: string, lvl?: string) => void, env?: Record<string, string | undefined>): Rule[] | null {
	if (obj === null) return null; // absent
	// unified pathRules array or legacy {rules: [...]} shape
	const list = Array.isArray(obj) ? obj : Array.isArray(obj?.rules) ? obj.rules : null;
	if (list === null) {
		notify(`guard: malformed config ${file} — skipped`, "warning");
		return null;
	}
	const kept: Rule[] = [];
	for (const r of list) {
		// shorthand: bare string pattern = deny (path default access)
		const rule = typeof r === "string" ? { pattern: r, access: "deny" as const } : r;
		if (typeof rule?.pattern !== "string" || (rule.access !== "allow" && rule.access !== "deny")) {
			notify(`guard: dropped malformed rule in ${file}`, "warning");
			continue;
		}
		if (rule.pattern.startsWith("regex:")) {
			notify(`guard: regex: patterns are reserved and not supported yet — dropped rule "${rule.pattern}"`, "warning");
			continue;
		}
		const { missingVars } = expandPattern(rule.pattern, env ?? process.env);
		if (missingVars.length > 0) {
			notify(`guard: rule pattern "${rule.pattern}" uses unset variable(s) ${missingVars.join(", ")} — rule cannot match`, "warning");
			continue;
		}
		kept.push(rule);
	}
	return kept;
}

export type CmdRule = { cmd: string; opts?: string[] };
// a plain string entry is shorthand: "wc" ≡ { cmd: "wc" }
export type CmdTables = { allowed: CmdRule[]; denied: CmdRule[]; prefixes?: string[] };

// command tables: global file is user-owned; template copied there on first run
export function loadCmds(globalFile: string, notify: (m: string, lvl?: string) => void, env?: Record<string, string | undefined>): CmdTables {
	// unified ~/.pi/agent/pi-guard.json is the only cmd source: it is
	// bootstrapped (cmdRules prefilled from the repo template) by env-config
	// before this runs. No template copy here — copying would clobber
	// env/behavior sections of a unified file.
	const raw = readJson(globalFile);
	// read the cmdRules subobject (unified shape); tolerate a flat fallback
	// table during transition.
	const obj = raw && raw.cmdRules && Array.isArray(raw.cmdRules.allowed) ? raw.cmdRules : raw;
	const norm = (l: any): CmdRule[] | null =>
		Array.isArray(l) && l.every((r) => typeof r === "string" || typeof r?.cmd === "string")
			? l.map((r) => (typeof r === "string" ? { cmd: r } : r))
			: null;
	const ok = (l: any): l is CmdRule[] => norm(l) !== null;
	if (!obj || !ok(obj.allowed) || !ok(obj.denied)) {
		notify("guard: malformed command tables in pi-guard.json — defaulting to empty", "warning");
		return { allowed: [], denied: [] };
	}
	return { allowed: norm(obj.allowed)!, denied: norm(obj.denied)!, prefixes: Array.isArray(obj.prefixes) ? obj.prefixes.filter((x: any) => typeof x === "string") : undefined };
}

export function loadDefaults(file: string, notify?: (m: string, lvl?: string) => void): Rule[] {
	return validRules(readJson(file), file, (m) => notify?.(m, "warning"), process.env) ?? [];
}

export function projectConsent(
	registryFile: string,
	cwd: string,
	env?: Record<string, string | undefined>
): "allowed" | "declined" | "unknown" {
	const reg = readRegistry(registryFile);
	const onList = (list: string[]) => list.some((p) => matchPath(p, cwd, env ?? process.env));
	if (onList(reg.allowed)) return "allowed";
	if (onList(reg.declined)) return "declined";
	return "unknown";
}

export function firstMatch(rules: Rule[], path: string, env?: Record<string, string | undefined>): Rule | undefined {
	return rules.find((r) => matchPath(r.pattern, path, env ?? process.env));
}

function readRegistry(file: string): Registry {
	// one-time migration: rename legacy guard-paths.json -> pi-guard-projects.json
	const legacy = file.replace("pi-guard-projects.json", "guard-paths.json");
	try {
		if (file !== legacy && !existsSync(file) && existsSync(legacy)) {
			mkdirSync(dirname(file), { recursive: true });
			renameSync(legacy, file);
		}
	} catch { /* fall through: both files read-only */ }
	const obj = readJson(file);
	return { allowed: Array.isArray(obj?.allowed) ? obj.allowed : [], declined: Array.isArray(obj?.declined) ? obj.declined : [] };
}

function writeRegistry(file: string, reg: Registry): void {
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, JSON.stringify({ allowed: reg.allowed, declined: reg.declined }, null, 2) + "\n");
}

export async function loadRules(opts: {
	cwd: string;
	userFile: string;
	defaultsFile: string;
	registryFile: string;
	env?: Record<string, string | undefined>;
	hasUI?: boolean;
	ask?: (cwd: string) => Promise<boolean>;
	notify?: (m: string, lvl?: string) => void;
}): Promise<{ rules: Rule[]; decide: (path: string, env?: Record<string, string | undefined>) => Promise<Rule | undefined> }> {
	const env = opts.env ?? process.env;
	const notify = opts.notify ?? (() => {});
	const reg = readRegistry(opts.registryFile);

	let project: Rule[] | null = null;
	const localFile = `${opts.cwd}/.pi/pi-guard.json`;
	const localLegacy = `${opts.cwd}/.pi/guard.json`; // tolerated, migrated mentally
	const localSource = existsSync(localFile) ? localFile : (existsSync(localLegacy) ? localLegacy : null);
	const onList = (list: string[]) => list.some((p) => matchPath(p, opts.cwd, env));
	if (localSource) {
		if (onList(reg.allowed)) {
			project = validRules(projectRuleObject(readJson(localSource)), localSource, notify, env);
		} else if (!onList(reg.declined) && opts.ask && opts.hasUI !== false) {
			if (await opts.ask(opts.cwd)) {
				reg.allowed.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
				project = validRules(projectRuleObject(readJson(localSource)), localSource, notify, env);
			} else {
				reg.declined.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
			}
		} else if (!onList(reg.declined)) {
			notify("guard: local project rules found but not allowed yet — skipped", "info");
		}
	}

	const userObj = readJson(opts.userFile);
	// unified pi-guard.json carries pathRules array; legacy flat guard.json keeps rules
	// undefined (malformed JSON) must still reach validRules for the warn;
	// null (file absent) is silent-skip.
	const userPaths = userObj === null
		? null
		: userObj === undefined ? undefined /* malformed: validRules warns */
		: Array.isArray(userObj.pathRules) ? userObj.pathRules : userObj.rules;
	const user = validRules(userPaths, opts.userFile, notify, env);
	// defaults come from the repo template's pathRules; gated by the USER
	// file's behavior.pathRules.defaults (spec: per-pipeline defaults toggle).
	const tbl = readJson(opts.defaultsFile);
	const defaults = (userObj?.behavior?.pathRules?.defaults === false)
		? null
		: validRules(tbl?.pathRules ?? tbl?.rules, opts.defaultsFile, notify, env);

	const rules: Rule[] = [...(project ?? []), ...(user ?? []), ...(defaults ?? [])];
	const decide = (path: string, penv: Record<string, string | undefined> = env): Promise<Rule | undefined> =>
		Promise.resolve(firstMatch(rules, path, penv));
	return { rules, decide };
}
