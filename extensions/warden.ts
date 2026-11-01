import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { canonicalPath } from "./patterns.ts";
import { analyzeCommand } from "./bash-filter.ts";
import { loadRules, loadDefaults, firstMatch, loadCmds, type Rule, type CmdTables } from "./config.ts";

type Kind = "read" | "write" | "reader" | "writer";

export function blockReason(rule: Rule, kind: Kind, path: string): string {
	const why = rule.reason ?? "this file matches your warden deny rules and may contain secrets or fragile configuration.";
	const parts = [
		`Blocked: ${kind === "read" || kind === "reader" ? "reading" : "writing"} "${path}" is denied by a warden rule (pattern: ${rule.pattern}). ${why}`,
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

type State = { rules: Rule[]; cwd: string; ruleFor: (p: string) => Rule | undefined; tables: CmdTables };

let state: State | null = null;

async function prepare(ctx: { cwd?: string; hasUI?: boolean; ui?: any }, defaultsFile: string): Promise<void> {
	const cwd = ctx.cwd ?? process.cwd();
	const notify = (m: string, lvl?: string) => { try { ctx.hasUI && ctx.ui?.notify(m, lvl as any); } catch {} };
	const tables = loadCmds(join(AGENT_DIR, "warden-cmds.json"), join(dirname(defaultsFile), "warden-cmds.json"), notify);
	try {
		const loaded = await loadRules({
			cwd,
			userFile: join(AGENT_DIR, "warden.json"),
			defaultsFile,
			registryFile: join(AGENT_DIR, "warden-paths.json"),
			hasUI: ctx.hasUI,
			ask: async (dir) => ctx.ui.confirm("warden: local rules", `Load local warden rules for ${dir}? [y/N]`),
			notify,
		});
			state = { cwd, rules: loaded.rules, tables, ruleFor: (p) => firstMatch(loaded.rules, p) };
	} catch (err) {
			const rules = loadDefaults(defaultsFile, notify);
		state = { cwd, rules, tables, ruleFor: (p) => firstMatch(rules, p) };
	}
}

function reset(): void {
	state = null;
}

export default function warden(pi: any) {
	const defaultsFile = join(dirname(fileURLToPath(import.meta.url))!, "..", "warden.json");

	pi.on("session_start", async (_e: any, ctx: any) => {
		await prepare(ctx, defaultsFile);
	});

	pi.on("tool_call", async (event: any, ctx: any) => {
		if (!state) await prepare(ctx ?? {}, defaultsFile);
		const s = state!;
		const cwd = ctx.cwd ?? s.cwd;
		const ruleFor = (p: string): Rule | undefined => s.ruleFor(p);

		const name = event.toolName as string;
		if (name === "read" || name === "write" || name === "edit") {
			const raw = event.input?.path;
			if (typeof raw !== "string" || raw === "") return undefined;
			const abs = canonicalPath(raw, cwd);
			let rule = ruleFor(abs);
			if (!rule && abs !== raw) rule = ruleFor(raw);
			if (rule?.access === "deny") {
				const k = (name === "read" ? "read" : "write") as Kind;
				ctx.hasUI && ctx.ui.notify(`warden: blocked ${k} of ${abs}`, "warning");
				return { block: true, reason: blockReason(rule, k, abs) };
			}
			return undefined;
		}

		if (name === "bash") {
			const cmd = event.input?.command;
			if (typeof cmd !== "string" || cmd === "") return undefined;
			const denied = (t: string): boolean => ruleFor(canonicalPath(t, cwd))?.access === "deny";
			const hit = analyzeCommand(cmd, s.tables, denied);
			if (hit) {
				const rule = ruleFor(canonicalPath(hit.path, cwd)) ?? ruleFor(hit.path);
				if (rule?.access === "deny") {
					ctx.hasUI && ctx.ui.notify(`warden: blocked bash ${hit.cmd} touching ${hit.path}`, "warning");
					return { block: true, reason: blockReason(rule, hit.kind as Kind, hit.path) };
				}
			}
		}
		return undefined;
	});
}

export { reset };
