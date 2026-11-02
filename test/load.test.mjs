import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync, mkdtempSync, mkdirSync, rmSync } from "node:fs";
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
	const { default: guard } = await import("../extensions/guard.ts");
	assert.equal(typeof guard, "function");
	const events = [];
	const pi = { on: (ev) => events.push(ev) };
	guard(pi);
	assert.ok(events.includes("session_start"), "must hook session_start");
	assert.ok(events.includes("tool_call"), "must hook tool_call");
});

test("loadCmds: unified cmdRules shape; missing global = empty, never self-writes", () => {
	const root = mkdtempSync(join(tmpdir(), "guard-load-"));
	const global = join(root, "agent", "pi-guard.json");
	try {
		const t = loadCmds(global, join(repo, "pi-guard.json"), () => {});
		assert.ok(!existsSync(global), "loadCmds must never bootstrap; bootstrapUnified owns that");
		assert.deepEqual(t, { allowed: [], denied: [] }, "missing global file = empty tables");

		// unified shape round-trips (cmdRules subobject)
		mkdirSync(dirname(global), { recursive: true });
		writeFileSync(global, JSON.stringify({ behavior: {}, cmdRules: { allowed: ["ls"], denied: ["rm"] } }));
		const u = loadCmds(global, join(repo, "pi-guard.json"), () => {});
		assert.ok(u.allowed.length === 1 && u.denied.length === 1);
		assert.equal(u.allowed[0].cmd, "ls");
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
});
