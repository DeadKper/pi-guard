import { homedir } from "node:os";

// ponytail: hand-rolled glob → regex; no picomatch dep for ~50 lines.

function esc(s: string): string {
	return s.replace(/[.+^${}()\[\]*\\?]/g, "\\$&");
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

export function globToRegExp(glob: string): RegExp {
	if (glob.startsWith("regex:")) {
		// reserved syntax (documented, not implemented in v1) — compile as regex
		return new RegExp(glob.slice("regex:".length));
	}
	let re = "";
	for (let i = 0; i < glob.length; i++) {
		const c = glob[i]!;
		if (c === "\\") {
			const nx = glob[i + 1];
			if (nx === undefined) { re += "\\\\"; continue; }
			re += nx === "\\" ? "\\\\\\\\" : esc(nx);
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
					re += "(?:.*)";
				}
				i = j - 1;
			} else {
				re += "[^/]*";
			}
		} else if (c === "?") {
			re += "[^/]";
		} else if (c === "{") {
			let depth = 1, j = i + 1, body = "";
			while (j < glob.length && depth > 0) {
				if (glob[j] === "{") depth++;
				else if (glob[j] === "}") { depth--; if (depth === 0) break; }
				body += glob[j]; j++;
			}
			re += "(?:" + body.split(",").map(esc).join("|") + ")";
			i = j;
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
	const { expanded, missingVars } = expandPattern(pattern, env);
	if (missingVars.length > 0) return false;
	// anchor both sides on the same leading-slash convention: absolute paths,
	// slashes on both sides stripped so `$EW/g*` with EW="x" can match "/x/gold"
	return globToRegExp(expanded.replace(/^\//, "")).test(path.replace(/^\//, ""));
}
