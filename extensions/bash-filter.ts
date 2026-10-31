// ponytail: tokenize + word-class, no shell lexer — accepted gaps per spec.
// readers leak file *contents*; writers mutate. wc -l/stat do neither.

const READERS = new Set(["cat", "head", "tail", "less", "more", "xxd", "base64", "hexdump", "strings", "sed", "awk", "grep", "rg", "source", "."]);
const WRITERS = new Set(["tee", "truncate", "rm", "shred", "mv", "cp", "touch", "install", "dd"]);
const READER_RE = /\b(cat|head|tail|less|more|xxd|base64|hexdump|strings|sed|awk|grep|rg|source)\b/;

export function tokenizeCommand(cmd: string): string[] {
	const out: string[] = [];
	for (const m of cmd.matchAll(/"([^"]*)"|'([^']*)'|\S+/g)) {
		const raw = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[0]!;
		if (m[1] !== undefined || m[2] !== undefined) { out.push(raw); continue; }
		// split attached redirection (`>/x/f`, `2>/dev/null`) into operator + operand
		const parts = raw.split(/(?<=[<>])(?=[^<>])|(?<=[^<>])(?=[<>])/);
		for (const part of parts) {
			if (part && /[<>]/.test(part) && part.length <= 2) { out.push(part); continue; }
			if (part) out.push(part);
		}
	}
	return out;
}

export function pathIn(tok: string, isPath: (t: string) => boolean): string | null {
	return (isPath(tok) || tok.split(/[$()`|;&=]/).some(isPath)) ? tok : null;
}

export function readerHit(tokens: string[], isPath: (t: string) => boolean): string | null {
	let sawPath: string | null = null;
	for (const t of tokens) {
		const p = pathIn(t, isPath);
		if (p !== null) sawPath = p;
	}
	if (sawPath === null) return null;
	if (tokens.some((t) => READERS.has(t))) return sawPath;
	if (tokens.some((t) => READER_RE.test(t) || t === ".")) return sawPath; // x=$(cat ...) style
	// input redirection: `< path`
	for (let i = 1; i < tokens.length; i++) {
		if (tokens[i - 1] === "<" && pathIn(tokens[i]!, isPath)) return pathIn(tokens[i]!, isPath);
	}
	return null;
}

// : < path — the `<`-before-path case covered above

export function writerHit(tokens: string[], isPath: (t: string) => boolean): string | null {
	let writerSeen = false;
	for (let i = 0; i < tokens.length; i++) {
		const tok = tokens[i]!;
		if (pathIn(tok, isPath) !== null && (writerSeen || tokens[i - 1] === ">" || tokens[i - 1] === ">>")) return tok;
		if (!isPath(tok) && WRITERS.has(tok)) writerSeen = true;
	}
	return null;
}
