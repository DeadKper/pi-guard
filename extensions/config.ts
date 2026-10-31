// ponytail: config = read 3 layers in trust order + one consent ask; nothing clever.
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { matchPath } from "./patterns.ts";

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

function validRules(obj: any, file: string, notify: (m: string, lvl?: string) => void): Rule[] | null {
	if (obj === null) return null; // absent
	if (obj === undefined || !Array.isArray(obj.rules)) {
		notify(`warden: malformed config ${file} — skipped`, "warning");
		return null;
	}
	return obj.rules.filter((r: any) => typeof r?.pattern === "string" && (r.access === "allow" || r.access === "deny"));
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
			project = validRules(readJson(localFile), localFile, notify);
		} else if (!onList(reg.declined) && opts.ask && opts.hasUI !== false) {
			if (await opts.ask(opts.cwd)) {
				reg.allowed.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
				project = validRules(readJson(localFile), localFile, notify);
			} else {
				reg.declined.push(opts.cwd);
				writeRegistry(opts.registryFile, reg);
			}
		} else if (!onList(reg.declined)) {
			notify("warden: local project rules found but not allowed yet — skipped", "info");
		}
	}

	const userObj = readJson(opts.userFile);
	const user = validRules(userObj, opts.userFile, notify);
	const defaults = (userObj?.defaultRules === false) ? null : validRules(readJson(opts.defaultsFile), opts.defaultsFile, notify);

	const rules: Rule[] = [...(project ?? []), ...(user ?? []), ...(defaults ?? [])];
	const decide = (path: string, penv: Record<string, string | undefined> = env): Promise<Rule | undefined> =>
		Promise.resolve(rules.find((r) => matchPath(r.pattern, path, penv)));
	return { rules, decide };
}
