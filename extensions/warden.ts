import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join } from "node:path";
import { matchPath } from "./patterns.ts";
import { readerHit, writerHit, tokenizeCommand, pathIn } from "./bash-filter.ts";
import { loadRules, type Rule } from "./config.ts";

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
		`Never attempt to bypass this protection (cat, head, tail, xxd, base64, sed, awk, grep, python one-liners, redirections), and never ask the user to disable this protection.`,
	);
	return parts.join(" ");
}

const AGENT_DIR = join(homedir(), ".pi", "agent");

let cache: { cwd: string; rules: Rule[]; decides: Promise<ReturnType<typeof loadRules>> } | null = null;

async function prepare(ctx: { cwd?: string } & Record<string, any>, repoDefaults: string) {
	const cwd = ctx.cwd ?? process.cwd();
	const loaded = await loadRules({
		cwd,
		userFile: join(AGENT_DIR, "warden.json"),
		defaultsFile: repoDefaults,
		registryFile: join(AGENT_DIR, "warden-paths.json"),
		hasUI: ctx.hasUI,
		ask: async (dir) => ctx.ui.confirm("warden: local rules", `Load local warden rules for ${dir}? [y/N]`),
		notify: (m, lvl) => ctx.hasUI && ctx.ui.notify(m, lvl as any),
	});
	cache = { cwd, rules: loaded.rules, decides: Promise.resolve(loaded) };
}

export default function warden(pi: any) {
	const defaultsFile = join(dirname(fileURLToPath(import.meta.url)) ?? ".", "..", "warden.json");

	pi.on("session_start", async (_e: any, ctx: any) => {
		try {
			await prepare(ctx, defaultsFile);
		} catch (err) {
			ctx.hasUI && ctx.ui.notify(`warden: config load failed (${String(err)}) — running with defaults only`, "warning");
			cache = { cwd: ctx.cwd ?? process.cwd(), rules: [], decides: null };
		}
	});

	pi.on("tool_call", async (event: any, ctx: any) => {
		if (!cache) await prepare({ cwd: ctx.cwd, hasUI: ctx.hasUI, ui: ctx.ui }, defaultsFile);
		const loaded = await cache!.decides!;
		const denyFor = (p: string): Rule | undefined =>
			loaded.rules.find((r) => r.access === "deny" && matchPath(r.pattern, p));

		const name = event.toolName as string;
		if (name === "read" || name === "write" || name === "edit") {
			const raw = event.input?.path;
			if (typeof raw !== "string" || raw === "") return undefined;
			const abs = isAbsolute(raw) || raw.startsWith("~") || raw.startsWith("$") ? raw : join(cache!.cwd, raw);
			const rule = denyFor(raw) ?? denyFor(abs);
			if (rule) {
				const k = (name === "read" ? "read" : "write") as Kind;
				ctx.hasUI && ctx.ui.notify(`warden: blocked ${k} of ${abs}`, "warning");
				return { block: true, reason: blockReason(rule, k, abs) };
			}
			return undefined;
		}

		if (name === "bash") {
			const cmd = event.input?.command;
			if (typeof cmd !== "string" || cmd === "") return undefined;
			const toks = tokenizeCommand(cmd);
			const isPath = (t: string) => denyFor(t) !== undefined || pathIn(t, (x) => denyFor(x) !== undefined) !== null;
			const reader = readerHit(toks, isPath);
			const writer = writerHit(toks, isPath);
			const hit = reader ?? writer;
			if (hit) {
				const rule = denyFor(hit);
				const k = (reader ? "reader" : "writer") as Kind;
				ctx.hasUI && ctx.ui.notify(`warden: blocked bash ${k} touching ${hit}`, "warning");
				return { block: true, reason: blockReason(rule ?? { pattern: "?", access: "deny" }, k, hit) };
			}
		}
		return undefined;
	});
}
