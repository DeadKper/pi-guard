import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadRules } from "../extensions/config.ts";

function sandbox() {
	const root = mkdtempSync(join(tmpdir(), "guard-cfg-"));
	return { root, cwd: join(root, "proj"), user: join(root, "home", "guard.json"), registry: join(root, "home", "guard-paths.json"), defaults: join(root, "repo", "guard.json") };
}

function setup() {
	const s = sandbox();
	mkdirSync(s.cwd, { recursive: true });
	mkdirSync(join(s.root, "home"), { recursive: true });
	mkdirSync(join(s.root, "repo"), { recursive: true });
	return s;
}

const EMPTY_ENV = { HOME: "/nonexistent" };
const denyEnv = { pattern: "**/.env*", access: "deny" };
const allowExample = { pattern: "**/.env.example", access: "allow" };
const allowAuth = { pattern: "**/auth.json", access: "allow" };
const denySsh = { pattern: "/tmp/no-ssh/**", access: "deny" };

function loader(s, opts = {}) {
	return loadRules({
		cwd: s.cwd, userFile: s.user, defaultsFile: s.defaults, registryFile: s.registry, env: { HOME: "/nonexistent" },
		ask: opts.ask, hasUI: opts.hasUI ?? true, notify: opts.notify ?? (() => {}),
	});
}

test("overlay order: consented project > user > defaults, first match wins", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv, { pattern: "/x/scratch", access: "allow" }] }));
	writeFileSync(s.user, JSON.stringify({ rules: [denySsh, { pattern: "/x/scratch", access: "deny" }] }));
	const proj = join(s.cwd, ".pi");
	mkdirSync(proj, { recursive: true });
	writeFileSync(join(proj, "guard.json"), JSON.stringify({ rules: [allowExample] }));
	writeFileSync(s.registry, JSON.stringify({ allowed: [s.cwd], declined: [] }));
	const r = await loader(s);
	assert.equal((await r.decide("/whatever/p/.env.example", EMPTY_ENV))?.access, "allow");
	assert.equal((await r.decide("/whatever/p/.env.local", EMPTY_ENV))?.access, "deny");
});

test("user overrides defaults; project absent", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv, allowExample] }));
	writeFileSync(s.user, JSON.stringify({ rules: [denySsh, allowAuth] }));
	const r = await loader(s);
	assert.equal((await r.decide("/a/auth.json", EMPTY_ENV))?.access, "allow");
	assert.equal((await r.decide("/a/.env2", EMPTY_ENV))?.access, "deny");
});

test("behavior.pathRules.defaults:false drops shipped defaults", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	writeFileSync(s.user, JSON.stringify({ behavior: { pathRules: { enabled: true, defaults: false } }, pathRules: [] }));
	const r = await loader(s);
	assert.equal(await r.decide("/a/.env", EMPTY_ENV), undefined);
});

test("behavior.pathRules.defaults:true keeps shipped defaults", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	writeFileSync(s.user, JSON.stringify({ behavior: { pathRules: { enabled: true, defaults: true } }, pathRules: [] }));
	const r = await loader(s);
	assert.equal((await r.decide("/a/.env", EMPTY_ENV))?.access, "deny");
});

test("malformed config skipped with notify, defaults still protect", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	const notes = [];
	writeFileSync(s.user, "{ not json");
	const r = await loader(s, { notify: (m) => notes.push(m) });
	assert.equal((await r.decide("/a/.env", EMPTY_ENV))?.access, "deny");
	assert.ok(notes.some((m) => /guard/i.test(String(m))), "notify about bad file");
});

test("missing files skip silently", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	const notes = [];
	const r = await loader(s, { notify: (m) => notes.push(m) });
	assert.equal((await r.decide("/a/.env", EMPTY_ENV))?.access, "deny");
	assert.equal(notes.length, 0);
});

test("consent: unlisted cwd with no UI → skipped with notify", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [] }));
	const proj = join(s.cwd, ".pi");
	mkdirSync(proj, { recursive: true });
	writeFileSync(join(proj, "guard.json"), JSON.stringify({ rules: [allowAuth] }));
	const notes = [];
	const r = await loader(s, { hasUI: false, notify: (m) => notes.push(m) });
	assert.equal(await r.decide("/a/auth.json", EMPTY_ENV), undefined);
	assert.ok(notes.length > 0);
});

test("consent: declined cwd skipped silently, no re-ask", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	mkdirSync(join(s.cwd, ".pi"), { recursive: true });
	writeFileSync(join(s.cwd, ".pi", "guard.json"), JSON.stringify({ rules: [allowAuth] }));
	writeFileSync(s.registry, JSON.stringify({ allowed: [], declined: [s.cwd] }));
	let asked = 0;
	const r = await loader(s, { hasUI: true, ask: async () => { asked++; return false; } });
	assert.equal(await r.decide("/a/auth.json", EMPTY_ENV), undefined);
	assert.equal(asked, 0);
});

test("consent: ask=yes persists exact cwd to allowed and loads with authority", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	mkdirSync(join(s.cwd, ".pi"), { recursive: true });
	writeFileSync(join(s.cwd, ".pi", "guard.json"), JSON.stringify({ rules: [allowExample] }));
	let asked = 0;
	const r = await loader(s, { hasUI: true, ask: async () => { asked++; return true; } });
	assert.equal(asked, 1);
	assert.equal((await r.decide("/a/.env.example", EMPTY_ENV))?.access, "allow");
	const reg = JSON.parse(readFileSync(s.registry, "utf8"));
	assert.deepEqual(reg.allowed, [s.cwd]);
});

test("consent: allowed-glob entry auto-loads without ask", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [denyEnv] }));
	mkdirSync(join(s.cwd, ".pi"), { recursive: true });
	writeFileSync(join(s.cwd, ".pi", "guard.json"), JSON.stringify({ rules: [allowAuth] }));
	writeFileSync(s.registry, JSON.stringify({ allowed: [s.root + "/**"], declined: [] }));
	let asked = 0;
	const r = await loader(s, { hasUI: true, ask: async () => { asked++; return true; } });
	assert.equal((await r.decide("/a/auth.json", EMPTY_ENV))?.access, "allow");
	assert.equal(asked, 0);
});

test("rule with missing variable is dropped at load with warning", async () => {
	const s = setup();
	writeFileSync(s.defaults, JSON.stringify({ rules: [{ pattern: "$NOPE/x", access: "deny" }, denyEnv] }));
	const notes = [];
	const r = await loader(s, { notify: (m) => notes.push(m) });
	assert.equal(await r.decide("/w/$NOPE/x-fuzz", EMPTY_ENV), undefined);
	assert.equal((await r.decide("/a/.env", EMPTY_ENV))?.access, "deny");
	assert.ok(notes.some((m) => String(m).includes("NOPE")));
});

import { firstMatch, loadDefaults } from "../extensions/config.ts";
test("firstMatch: allow-before-deny in same list returns the allow", () => {
	const rules = [allowExample, denyEnv];
	assert.equal(firstMatch(rules, "/p/.env.example", EMPTY_ENV)?.access, "allow");
	assert.equal(firstMatch(rules, "/p/.env", EMPTY_ENV)?.access, "deny");
});

test("loadDefaults: malformed/missing fallback yields []", async (t) => {
	await t.test("missing", async () => { assert.deepEqual(loadDefaults("/definitely/not/here.json"), []); });
	await t.test("malformed", async () => {
		const s = setup();
		writeFileSync(s.defaults, "{ bad json");
		assert.deepEqual(loadDefaults(s.defaults), []);
	});
});

test("path rule shorthand: bare string = deny", async () => {
	const s = setup();
	writeFileSync(s.user, JSON.stringify({ pathRules: ["/a/.env", { pattern: "/a/public", access: "allow" }] }));
	const r = await loader(s);
	assert.equal((await r.decide("/a/.env"))?.access, "deny");
	assert.equal((await r.decide("/a/public"))?.access, "allow");
});
