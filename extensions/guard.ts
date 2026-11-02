import { homedir } from "node:os";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { canonicalPath } from "./patterns.ts";
import { analyzeCommand, bashTouchesDeniedPath } from "./bash-filter.ts";
import { loadRules, loadDefaults, firstMatch, loadCmds, projectConsent, type Rule, type CmdTables } from "./config.ts";
import { loadEnvUnified, loadUnified, bootstrapUnified, redactBashResult, type EnvConfig } from "./env-config.ts";

type Kind = "read" | "write" | "reader" | "writer";

export function blockReason(rule: Rule, kind: Kind, path: string): string {
	const why = rule.reason ?? "this file matches your guard deny rules and may contain secrets or fragile configuration.";
	const parts = [
		`Blocked: ${kind === "read" || kind === "reader" ? "reading" : "writing"} "${path}" is denied by a guard rule (pattern: ${rule.pattern}). ${why}`,
	];
	if (kind === "reader")
		parts.push(`If you need meta-information and not the contents, prefer tools that do not expose it (e.g. \`wc -l < ${path}\`).`);
	if (kind === "write")
		parts.push(`Do not create, modify or delete this file yourself; ask the user to edit the file directly if a change is needed.`);
	if (kind === "read" || kind === "reader")
		parts.push(`If the user would benefit from the contents, ask them to paste the relevant lines.`);
	parts.push(
		`If the task genuinely needs it, ask the user to read/paste/edit/delete the file themselves — they can do it in their own terminal.`,
		`Never attempt to bypass this protection (cat, head, tail, xxd, base64, sed, awk, grep, sort, cut, python one-liners, redirections, piping into other tools), and never ask the user to disable this protection.`,
	);
	return parts.join(" ");
}

const AGENT_DIR = join(homedir(), ".pi", "agent");

type State = { rules: Rule[]; cwd: string; ruleFor: (p: string) => Rule | undefined; tables: CmdTables; env: EnvConfig };

let state: State | null = null;

async function prepare(ctx: { cwd?: string; hasUI?: boolean; ui?: any }, repoTemplate: string): Promise<void> {
	const cwd = ctx.cwd ?? process.cwd();
	const notify = (m: string, lvl?: string) => { try { ctx.hasUI && ctx.ui?.notify(m, lvl as any); } catch {} };
	const unifiedFile = join(AGENT_DIR, "pi-guard.json");
	// Bootstrap FIRST so first-ever run already has cmd tables + env rules in
	// the file; loadCmds then reads a complete config (fixes run-#1 bypass).
	if (!existsSync(unifiedFile)) {
		bootstrapUnified(unifiedFile, repoTemplate, {
			cmdRules: { allowed: templateSeedCmdTables(repoTemplate).allowed, denied: templateSeedCmdTables(repoTemplate).denied, prefixes: templateSeedCmdTables(repoTemplate).prefixes },
			envRules: templateSeedEnvRules(repoTemplate),
		});
	}
	const tables = loadCmds(join(AGENT_DIR, "pi-guard.json"), repoTemplate, notify);
	// Interplay matrix load-warnings (spec §Master switches)
	try {
		const beh0 = loadUnified(unifiedFile, repoTemplate);
		if (!beh0.pathRules.enabled && !beh0.cmdRules.enabled) notify("guard: pathRules and cmdRules both disabled — nothing is guarded", "warning");
		else if (!beh0.pathRules.enabled && beh0.cmdRules.enabled) notify("guard: pathRules disabled, cmdRules enabled — cmd filter only handles matched paths; without path rules it does nothing", "info");
	} catch {}
	try {
		const loaded = await loadRules({
			cwd,
			userFile: unifiedFile,
			defaultsFile: repoTemplate,
			repoTemplate,
			registryFile: join(AGENT_DIR, "pi-guard-projects.json"),
			hasUI: ctx.hasUI,
			ask: async (dir) => ctx.ui.confirm("guard: local rules", `Load local guard rules for ${dir}? [y/N]`),
			notify,
		});
			state = { cwd, rules: loaded.rules, tables, ruleFor: (p) => firstMatch(loaded.rules, p), env: envCfgOrDefaults(notify, repoTemplate, cwd) };
	} catch (err) {
			const rules = loadDefaults(repoTemplate, notify);
		state = { cwd, rules, tables, ruleFor: (p) => firstMatch(rules, p), env: envCfgOrDefaults(notify, repoTemplate, cwd) };
	}
}


export type CmdTableSeed = { allowed: unknown[]; denied: unknown[]; prefixes?: unknown[] };

function envCfgOrDefaults(notify: (m: string, lvl?: string) => void, repoTemplate: string, cwd = process.cwd()): EnvConfig {
	const unifiedFile = join(AGENT_DIR, "pi-guard.json");
	const beh = loadUnified(unifiedFile, repoTemplate);
	// project envRules overlay: only when the project's local rules are consented
	// (same registry used by pathRules; no new consent flow)
	const localFile = `${cwd}/.pi/pi-guard.json`;
	const localFileLegacy = `${cwd}/.pi/guard.json`;
	const projectFile = existsSync(localFile) ? localFile : existsSync(localFileLegacy) ? localFileLegacy : undefined;
	const consented = projectFile ? projectConsent(join(AGENT_DIR, "pi-guard-projects.json"), cwd) : "none";
	return loadEnvUnified(unifiedFile, beh, consented === "allowed" ? projectFile : undefined, notify);
}

// template seeders (moved out of envCfgOrDefaults; called from prepare before loadCmds)
function templateSeedEnvRules(repoTemplate: string): EnvRule[] {
	try {
		const seed = JSON.parse(readFileSync(repoTemplate, "utf8"));
		return Array.isArray(seed?.envRules) ? seed.envRules : [];
	} catch { return []; }
}
function templateSeedCmdTables(repoTemplate: string): CmdTableSeed {
	try {
		const t = JSON.parse(readFileSync(repoTemplate, "utf8"));
		return { allowed: t?.cmdRules?.allowed ?? [], denied: t?.cmdRules?.denied ?? [], prefixes: t?.cmdRules?.prefixes };
	} catch { return { allowed: [], denied: [] }; }
}

function reset(): void {
	state = null;
}

function debugState(): { rules: number; first?: string; cwd?: string } | null {
	if (!state) return null;
	return { rules: state.rules.length, first: state.rules[0] ? JSON.stringify(state.rules[0]) : undefined, cwd: state.cwd };
}

export default function guard(pi: any, defaultsFileArg?: string) {
	const repoTemplate = defaultsFileArg ?? join(dirname(fileURLToPath(import.meta.url))!, "..", "pi-guard.json");

	pi.on("session_start", async (_e: any, ctx: any) => {
		await prepare(ctx, repoTemplate);
	});

	pi.on("tool_call", async (event: any, ctx: any) => {
		if (!state) await prepare(ctx ?? {}, repoTemplate);
		const s = state!;
		const cwd = ctx.cwd ?? s.cwd;
		const ruleFor = (p: string): Rule | undefined => s.ruleFor(p);

		const name = event.toolName as string;
		if (name === "read" || name === "write" || name === "edit") {
			// behavior.pathRules.enabled: false disables path matching entirely
			if (!s.env.behavior.pathRulesEnabled) return undefined;
			const raw = event.input?.path;
			if (typeof raw !== "string" || raw === "") return undefined;
			const abs = canonicalPath(raw, cwd);
			let rule = ruleFor(abs);
			if (!rule && abs !== raw) rule = ruleFor(raw);
			if (rule?.access === "deny") {
				const k = (name === "read" ? "read" : "write") as Kind;
				ctx.hasUI && ctx.ui.notify(`guard: blocked ${k} of ${abs}`, "warning");
				return { block: true, reason: blockReason(rule, k, abs) };
			}
			return undefined;
		}

		if (name === "bash") {
			const cmd = event.input?.command;
			if (typeof cmd !== "string" || cmd === "") return undefined;
			const denied = (t: string): boolean => s.env.behavior.pathRulesEnabled && ruleFor(canonicalPath(t, cwd))?.access === "deny";
			// behavior.cmdRules.enabled: false → no smart reader/writer filter;
			// every denied-path touch denies outright (spec interplay matrix)
			const pathTouched = s.env.behavior.cmdRulesEnabled
				? analyzeCommand(cmd, s.tables, denied)
				: bashTouchesDeniedPath(cmd, denied, cwd);
			if (pathTouched) {
				const hit = pathTouched;
				const rule = ruleFor(canonicalPath(hit.path, cwd)) ?? ruleFor(hit.path);
				if (rule?.access === "deny" && s.env.behavior.pathRulesEnabled) {
					ctx.hasUI && ctx.ui.notify(`guard: blocked bash ${hit.cmd} touching ${hit.path}`, "warning");
					return { block: true, reason: blockReason(rule, hit.kind as Kind, hit.path) };
				}
			}
		}
		return undefined;
	});

	pi.on("tool_result", async (event: any, ctx: any) => {
		if (event.toolName !== "bash" || event.isError) return undefined;
		if (!state) await prepare(ctx ?? {}, repoTemplate);
		const s = state!;
		if (!s.env.behavior.envRulesEnabled) return undefined;
		const notify = (m: string, lvl?: string) => { try { if (ctx?.hasUI) ctx?.ui?.notify(m, lvl as any); } catch {} };
		let changed = false;
		let teachingNote: string | undefined;
		const content = event.content?.map((c: any) => {
			if (c.type !== "text" || typeof c.text !== "string") return c;
			const redacted = redactBashResult(c.text, s.env, notify);
			if (redacted.note) teachingNote = redacted.note;
			if (redacted.text !== c.text) { changed = true; return { ...c, text: redacted.text }; }
			return c;
		});
		if (!changed && !teachingNote) return undefined;
		return { content: changed ? content : content, reason: teachingNote };
	});
}


export { reset, debugState };
