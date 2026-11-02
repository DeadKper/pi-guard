// ponytail: statement splitting + first-word-as-command classification.
// NOT a shell interpreter: word semantics only; unknown commands pass (accepted gap).
import { join } from "node:path";
// Command tables (allowed/denied, opts = any-of): seeded at bootstrap into
// Command tables (allowed/denied): read from the unified ~/.pi/agent/pi-guard.json,

export type CmdRule = { cmd: string; opts?:string[] };
export type CmdTables = { allowed: CmdRule[]; denied: CmdRule[]; prefixes?: string[] };

// cmdRules disabled fallback: does the command text touch a denied path at all?
export function bashTouchesDeniedPath(cmd: string, isPath: (t: string) => boolean, cwd = ""): Hit | null {
	for (const t of tokenizeCommand(cmd)) {
		if (/^[~.]?\//.test(t) && isPath(t)) return { kind: "writer", path: t, rule: { cmd: "?" } };
		// bare relative (e.g. `.env`, `secrets.txt`) resolves against cwd
		if (!/^[~.]?\//.test(t) && !/^-[A-Za-z-]/.test(t) && !/^\$|^\(/.test(t) && cwd && isPath(join(cwd, t))) {
			return { kind: "writer", path: join(cwd, t), rule: { cmd: "?" } };
		}
	}
	return null;
}

export function tokenizeCommand(cmd: string): string[] {
	const out: string[] = [];
	for (const m of cmd.matchAll(/"([^"]*)"|'([^']*)'|\S+/g)) {
		const raw = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[0]!;
		if (m[1] !== undefined || m[2] !== undefined) { out.push(raw); continue; }
		// split attached redirection (`>/x/f`) into operator + operand
		for (const part of raw.split(/(?<=[<>])(?=[^<>])|(?<=[^<>])(?=[<>])/)) if (part) out.push(part);
	}
	return out;
}

// statements on ;/&&/||, pipes inside; quoted text is protected by tokenize
export function statements(cmd: string): string[][] {
	const chunks: string[][] = [];
	for (const line of cmd.split("\n")) {
		let cur: string[] = [];
		for (const t of tokenizeCommand(line)) {
			for (const part of t.split(/(;|\|\||&&|\|)/)) {
				if (part === ";" || part === "&&" || part === "||" || part === "|") { chunks.push(cur); cur = []; }
				else if (part) cur.push(part);
			}
		}
		chunks.push(cur);
	}
	return chunks.filter((c) => c.length > 0 || chunks.length === 1);
}

const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
const DEFAULT_PREFIXES = ["sudo", "doas", "pkexec", "env", "eval", "exec", "nice", "nohup", "timeout", "command", "builtin"];
const VALUE_OPTS = new Set(["-u", "-g", "-p", "-n", "-k"]);
const BASENAME = /\/|\$/;
const SHELL_READER_RE = /(?<![\w$])(cat|head|tail|less|more|xxd|base64|hexdump|strings|sed|awk|grep|rg|source)\b/;

export type Hit = { kind: "reader" | "writer"; path: string; rule: CmdRule; cmd: string };

export function analyzeStatement(toks: string[], tables: CmdTables, isPath: (t: string) => boolean): Hit | null {
	if (!toks.some((t) => pathIn(t, isPath))) return null;
	const prefixes = new Set(tables.prefixes && tables.prefixes.length > 0 ? tables.prefixes : DEFAULT_PREFIXES);
	let i = 0;
	// skip stacked wrappers + env assignments + wrapper flags (with known value flags) until a real command
	// breaks at the first real cmd, so flag/number skipping never eats a subcommand's own args
	while (i < toks.length) {
		const t = toks[i]!;
		if (prefixes.has(t) || ENV_ASSIGN.test(t) || /^-?[0-9]+[a-zA-Z%]*$/.test(t)) { i++; continue; }
		if (t.startsWith("-")) { i += VALUE_OPTS.has(t) ? 2 : 1; continue; }
		break;
	}
	if (i >= toks.length) return null;
	const rawCmd = toks[i]!;
	const cmd = (BASENAME.test(rawCmd) ? rawCmd.split("/").pop() ?? rawCmd : rawCmd).replace(/[(){}]$/g, "").replace(/["']/g, "");
	const opts = toks.slice(i + 1);
	if (ruleFor(tables.allowed, cmd, opts)) return null; // explicitly allowed (e.g. wc, grep -q)
	const deniedHit = ruleFor(tables.denied, cmd, opts);
	if (deniedHit) {
		const path = toks.find((t) => pathIn(t, isPath))!;
		const isWriter = WRITER_CMDS.has(cmd);
		return { kind: isWriter ? "writer" : "reader", path, rule: deniedHit, cmd };
	}
	if (ruleFor(tables.allowed, cmd, opts)) return null; // explicitly allowed (e.g. wc, grep -q)
	// redirection into a denied path from any command
	const redirIndex = toks.findIndex((t) => t === ">" || t === ">>");
	if (redirIndex !== -1 && redirIndex + 1 < toks.length && pathIn(toks[redirIndex + 1]!, isPath)) {
		return { kind: "writer", path: toks[redirIndex + 1]!, rule: { cmd }, cmd };
	}
	// unknown command: still catch embedded subshell readers like `x=$(cat /x/f)`
	const sub = toks.find((t) => {
		const m = t.match(SHELL_READER_RE);
		return m && tables.denied.some((d) => d.cmd === m[1]);
	});
	if (sub) {
		const m = sub.match(SHELL_READER_RE)!;
		return { kind: "reader", path: toks.find((t) => pathIn(t, isPath))!, rule: { cmd: m[1] }, cmd: m[1]! };
	}
	return null;
}

const WRITER_CMDS = new Set(["tee", "truncate", "rm", "shred", "mv", "cp", "touch", "install", "dd"]);

function bundleMatch(o: string, w: string): boolean {
	if (o === w) return true;
	if (w.endsWith("=") && o.startsWith(w)) return true;
	if (w + "=" === o || o.startsWith(w + "=")) return true;
	// `-wq` bundles a wanted `-q` when every wanted short letter is in the bundle
	// bundling only for single-letter wants: -wq implies -q; -prx does NOT imply -print
	if (/^-[a-zA-Z]$/.test(w) && /^-[a-zA-Z]+$/.test(o)) {
		return o.slice(1).includes(w[1]!);
	}
	return false;
}

function ruleFor(list: CmdRule[], cmd: string, opts: string[]): CmdRule | undefined {
	for (const r of list) {
		if (r.cmd !== cmd) continue;
		if (!r.opts || r.opts.length === 0) return r;
		// opts is an OR: any listed option present (as flag, prefix=, or bundled short like `-wq` for `-q`)
		if (opts.some((o) => r.opts!.some((w) => bundleMatch(o, w)))) return r;
	}
	return undefined;
}

// a token can carry a denied path embedded in subshell text, e.g. `$(cat /x/f)`
function pathIn(tok: string, isPath: (t: string) => boolean): string | null {
	return (isPath(tok) || tok.split(/[$()`|;&=]/).some(isPath)) ? tok : null;
}

export function analyzeCommand(cmd: string, tables: CmdTables, isPath: (t: string) => boolean): Hit | null {
	for (const st of statements(cmd)) {
		const hit = analyzeStatement(st, tables, isPath);
		if (hit) return hit;
	}
	return null;
}
