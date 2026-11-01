import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync, mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve as presolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadCmds } from "../extensions/config.ts";

const repo = presolve(fileURLToPath(new URL("..", import.meta.url)));

test("package manifest declares the extension so pi loads it", () => {
	const pkg = JSON.parse(readFileSync(join(repo, "package.json"), "utf8"));
	assert.ok(pkg.pi, 'package.json must contain a "pi" manifest (top-level "extensions" is ignored by pi)');
	assert.ok(Array.isArray(pkg.pi.extensions) && pkg.pi.extensions.length > 0, "pi.extensions must be a non-empty array");
	for (const e of pkg.pi.extensions) {
		const p = presolve(repo, e);
		assert.ok(existsSync(p), `declared extension path must exist: ${e}`);
	}
});

test("extension registers session_start and tool_call handlers", async () => {
	const { default: warden } = await import("../extensions/warden.ts");
	assert.equal(typeof warden, "function");
	const events = [];
	const pi = { on: (ev) => events.push(ev) };
	warden(pi);
	assert.ok(events.includes("session_start"), "must hook session_start");
	assert.ok(events.includes("tool_call"), "must hook tool_call");
});

test("loadCmds copies template to a missing global location", () => {
	const root = mkdtempSync(join(tmpdir(), "warden-load-"));
	const global = join(root, "agent", "warden-cmds.json");
	try {
		const t = loadCmds(global, join(repo, "warden-cmds.json"), () => {});
		assert.ok(existsSync(global), "template must be copied to global on first load");
		assert.ok(t.allowed.length > 0 && t.denied.length > 0);
		assert.ok(Array.isArray(t.prefixes), "prefixes must round-trip from the template");
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
});
