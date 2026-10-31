import { homedir } from "node:os";
import { resolve, isAbsolute } from "node:path";

// ponytail: hand-rolled glob → regex; no picomatch dep for ~60 lines.

function esc(s: string): string {
	return s.replace(/[.+^${}()[\]*\\?]/g, "\\$&");
}

export function expandPattern(pattern: string, env: Record<string, string | undefined> = process.env): {
	expanded: string;
	missingVars: string[];
} {
	const missing: string[] = [];
	let out = pattern.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, braced, plain) => {
		const name = braced ?? plain;
		const val = (name === "HOME" ? env.HOME ?? homedir() : env[name]);
		if (val === undefined) {
			missing.push(name);
			return "";
		}
		// expanded values are literal: glob metacharacters in env content are escaped
		return esc(val);
	});
	out = out.replace(/^~(?=\/|$)/, env.HOME ?? homedir());
	return { expanded: out, missingVars: missing };
}

// `{a,b}` (with nesting) → cartesian product of brace-free patterns
function expandBraces(glob: string, depth = 0): string[] {
	const open = glob.indexOf("{");
	if (open === -1 || depth > 16) return [glob];
	let d = 0, end = -1;
	for (let i = open; i < glob.length; i++) {
		const c = glob[i]!;
		if (c === "{") d++;
		else if (c === "}") { d--; if (d === 0) { end = i; break; } }
	}
	if (end === -1) return [glob];
	const pre = glob.slice(0, open), post = glob.slice(end + 1);
	const body = glob.slice(open + 1, end);
	const alts: string[] = [];
	let nest = 0, acc = "";
	for (const ch of body) {
		if (ch === "{") nest++;
		if (ch === "}") nest = Math.max(0, nest - 1);
		if (ch === "," && nest === 0) { alts.push(acc); acc = ""; continue; }
		acc += ch;
	}
	alts.push(acc);
	return alts.flatMap((a) => expandBraces(pre + a + post, depth + 1));
}

export function globToRegExp(glob: string): RegExp {
	let re = "";
	for (let i = 0; i < glob.length; i++) {
		const c = glob[i]!;
		if (c === "\\") {
			const nx = glob[i + 1];
			if (nx === undefined) { re += "\\\\"; continue; }
			re += nx === "\\" ? "\\\\" : esc(nx);
			i++;
		} else if (c === "*") {
			if (glob[i + 1] === "*") {
				let j = i + 2;
				if (glob[j] === "/") j++;
				if (j >= glob.length) {
					// trailing `/**` (or bare `**`) also equals the prefix itself
					if (re.endsWith("/")) re = re.slice(0, -1);
					re += "(?:/.*)?";
				} else {
					if (glob[j - 1] === "/") {
						// mid `**` may span zero segments: `a/**/b` matches `a/b`
						re += "(?:.*/)*";
						i = j - 1;
					} else {
						re += "(?:.*)";
						i = j - 1;
					}
				}
			} else {
				re += "[^/]*";
			}
		} else if (c === "?") {
			re += "[^/]";
		} else if (c === "[") {
			const end = glob.indexOf("]", i + 1);
			if (end === -1) { re += esc(c); continue; }
			re += "[" + glob.slice(i + 1, end).replace(/\\/g, "\\\\") + "]";
			i = end;
		} else {
			re += esc(c);
		}
	}
	return new RegExp("^" + re + "$");
}

export function matchPath(pattern: string, path: string, env: Record<string, string | undefined> = process.env): boolean {
	if (typeof path !== "string" || path === "") return false;
	if (pattern.startsWith("regex:")) return false; // reserved syntax, not implemented in v1
	const { expanded, missingVars } = expandPattern(pattern, env);
	if (missingVars.length > 0) return false;
	// anchor both sides on the same leading-slash convention: absolute paths,
	// slashes on both sides stripped so `$EW/g*` with EW="x" can match "/x/gold"
	const pat = expanded.replace(/^\//, "");
	const p = path.replace(/^\//, "");
	return expandBraces(pat).some((g) => globToRegExp(g).test(p));
}

// canonical form of a *target* path/person token: expand ~/$VAR, resolve . and ..
export function canonicalPath(raw: string, cwd: string, env: Record<string, string | undefined> = process.env): string {
	const { expanded } = expandPattern(raw, env);
	if (isAbsolute(expanded)) return resolve(expanded);
	return resolve(cwd, expanded);
}
