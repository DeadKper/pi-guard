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
import { readFileSync as rf } from "node:fs";
// shipped path rules: template suffixes allowed, real env files denied
const SHIPPED_PATH_RULES = JSON.parse(rf(new URL("../pi-guard.json", import.meta.url), "utf8")).pathRules
  .map((r) => (typeof r === "string" ? { pattern: r, access: "deny" } : r));
const pathHit = (p) => firstMatch(SHIPPED_PATH_RULES, p, EMPTY_ENV)?.access;
test("shipped: template suffixes (.j2 etc.) allowed", () => {
	for (const p of ["/p/.env.j2", "/p/.env.jinja", "/p/.env.jinja2", "/p/.env.template", "/p/.env.example"])
		assert.equal(pathHit(p), "allow", p);
});
test("shipped: bare .env, config-ext and env-name suffixes denied", () => {
	for (const p of [
		"/p/.env", "/p/.env.json", "/p/.env.jsonc", "/p/.env.toml", "/p/.env.yaml",
		"/p/.env.yml", "/p/.env.ini", "/p/.env.cfg", "/p/.env.conf", "/p/.env.properties",
		"/p/.env.local", "/p/.env.dev", "/p/.env.development", "/p/.env.prod",
		"/p/.env.production", "/p/.env.staging", "/p/.env.stage", "/p/.env.qa", "/p/.env.test",
	])
		assert.equal(pathHit(p), "deny", p);
});
test("shipped: unknown suffixes (.env.erb) neither denied nor claimed", () => {
	assert.equal(pathHit("/p/.env.erb"), undefined);
});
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
