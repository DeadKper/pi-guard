// ponytail: config = read 3 layers in trust order + one consent ask; nothing clever.
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { matchPath, expandPattern } from "./patterns.ts";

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

function validRules(obj: any, file: string, notify: (m: string, lvl?: string) => void, env?: Record<string, string | undefined>): Rule[] | null {
	if (obj === null) return null; // absent
	if (obj === undefined || !Array.isArray(obj.rules)) {
		notify(`warden: malformed config ${file} — skipped`, "warning");
		return null;
	}
	const kept: Rule[] = [];
	for (const r of obj.rules) {
		if (typeof r?.pattern !== "string" || (r.access !== "allow" && r.access !== "deny")) {
			notify(`warden: dropped malformed rule in ${file}`, "warning");
			continue;
		}
		if (r.pattern.startsWith("regex:")) {
			notify(`warden: regex: patterns are reserved and not supported yet — dropped rule "${r.pattern}"`, "warning");
			continue;
		}
		const { missingVars } = expandPattern(r.pattern, env ?? process.env);
		if (missingVars.length > 0) {
			notify(`warden: rule pattern "${r.pattern}" uses unset variable(s) ${missingVars.join(", ")} — rule cannot match`, "warning");
			continue;
		}
		kept.push(r);
	}
	return kept;
}

export function loadDefaults(file: string, notify?: (m: string, lvl?: string) => void): Rule[] {
	return validRules(loadJson(file) as any, file, (m) => notify?.(m, "warning").valueOf(), process.env as any) ?? [];
}

import { readFileSync as _rf, existsSync as _es } from "node:fs";
function loadJson(file: string): any | null {
	if (!_es(file)) return null;
	try { return JSON.parse(_rf(file, "utf8")); } catch { return undefined; }
}

export function firstMatch(rules: Rule[], path: string, env?: Record<string, string | undefined>): Rule | undefined {
	return rules.find((r) => matchPath(r.pattern, path, env ?? process.env));
}

function readRegistry(file: string): Registry {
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
	const localFile = `${opts.cwd}/.pi/warden.json`;
	const onList = (list: string[]) => list.some((p) => matchPath(p, opts.cwd, env));
	if (existsSync(localFile)) {
		if (onList(reg.allowed)) {
			project = validRules(readJson(localFile), localFile, notify, env);
		} else if (!onList(reg.declined) && opts.ask && opts.hasUI !== false) {
			if (await opts.ask(opts.cwd)) {
				reg.allowed.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
				project = validRules(readJson(localFile), localFile, notify, env);
			} else {
				reg.declined.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
			}
		} else if (!onList(reg.declined)) {
			notify("warden: local project rules found but not allowed yet — skipped", "info");
		}
	}

	const userObj = readJson(opts.userFile);
	const user = validRules(userObj, opts.userFile, notify, env);
	const defaults = (userObj?.defaultRules === false) ? null : validRules(readJson(opts.defaultsFile), opts.defaultsFile, notify, env);

	const rules: Rule[] = [...(project ?? []), ...(user ?? []), ...(defaults ?? [])];
	const decide = (path: string, penv: Record<string, string | undefined> = env): Promise<Rule | undefined> =>
		Promise.resolve(firstMatch(rules, path, penv));
	return { rules, decide };
}
