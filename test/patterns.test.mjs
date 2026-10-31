import { test } from "node:test";
import assert from "node:assert/strict";
import { expandPattern, matchPath } from "../extensions/patterns.ts";

test("double-star catches nested dotenv", () => {
  assert.equal(matchPath("**/.env*", "/home/u/p/.env"), true);
  assert.equal(matchPath("**/.env*", "/home/u/p/sub/deep/.env.local"), true);
});

test("~ expands via $HOME / process env", () => {
  const env = { HOME: "/tmp/warden-test-home" };
  assert.equal(matchPath("~/.ssh/**", "/tmp/warden-test-home/.ssh/id_rsa", env), true);
  assert.equal(matchPath("$HOME/.ssh/**", "/tmp/warden-test-home/.ssh/id_rsa", env), true);
  assert.equal(matchPath("~/.ssh/**", "/tmp/warden-test-home/.ssh", env), true);
  assert.equal(matchPath("~/.ssh/**", "/tmp/warden-test-home/.ssh2/a", env), false);
});

test("brace alternation and literal fallthrough", () => {
  assert.equal(matchPath("**/*.{pem,key}", "/x/server.pem"), true);
  assert.equal(matchPath("**/*.{pem,key}", "/x/server.key"), true);
  assert.equal(matchPath("**/*.{pem,key}", "/x/server.txt"), false);
});

test("expanded values are literal, not patterns", () => {
  assert.equal(matchPath("$EW/g*", "/x/gold", { EW: "x" }), true);
  assert.equal(matchPath("$EW/g*", "/x/gold", { EW: "x/**" }), false);
});

test("missing variable: rule cannot match, var is reported", () => {
  const r = expandPattern("$NOPE/a", {});
  assert.ok(r.missingVars.includes("NOPE"));
  assert.equal(matchPath("$NOPE/a", "/whatever/a", {}), false);
});

test("single star does not cross path separator", () => {
  assert.equal(matchPath("*", "/x/y"), false);
  assert.equal(matchPath("*.pem", "/x/y/server.pem"), false);
});

test("question mark does not cross separator, char classes work", () => {
  assert.equal(matchPath("/x/?", "/x/y"), true);
  assert.equal(matchPath("/x/?", "/x/y/z"), false);
  assert.equal(matchPath("/x/[a-z]*", "/x/server"), true);
  assert.equal(matchPath("/x/[a-z]*", "/x/9 Lives"), false);
});

test("exact path match", () => {
  assert.equal(matchPath("/home/u/.pi/agent/auth.json", "/home/u/.pi/agent/auth.json"), true);
  assert.equal(matchPath("/home/u/.pi/agent/auth.json", "/home/u/.pi/agent/auth.json.bak"), false);
});

test("nested brace alternatives keep their glob semantics", () => {
	assert.equal(matchPath("**/{keys/**,*.key}", "/x/server.key"), true);
	assert.equal(matchPath("**/{keys/**,*.key}", "/x/keys/a"), true);
	assert.equal(matchPath("~/{a,b}/f", "/tmp/warden-test-home2/a/f", { HOME: "/tmp/warden-test-home2" }), true);
});

test("regex: prefix is not implemented in v1 — rule cannot match", () => {
	assert.equal(matchPath("regex:.env", "/x/.env"), false);
});

import { canonicalPath } from "../extensions/patterns.ts";
test("canonical target expansion: ~, $HOME, $VAR, . and ..", () => {
	assert.equal(canonicalPath("~/.ssh/id_rsa", "/w", { HOME: "/tmp/warden-test-home" }), "/tmp/warden-test-home/.ssh/id_rsa");
	assert.equal(canonicalPath("$HOME/.ssh/id_rsa", "/w", { HOME: "/tmp/warden-test-home" }), "/tmp/warden-test-home/.ssh/id_rsa");
	assert.equal(canonicalPath("$EW/g/../f", "/w", { EW: "/x" }), "/x/f");
	assert.equal(canonicalPath("f.env", "/w", {}), "/w/f.env");
	assert.equal(canonicalPath("./auth.json", "/home/u/.pi/agent/", {}), "/home/u/.pi/agent/auth.json");
});

test("target-side expansion defeats the literal bypass", () => {
	assert.equal(matchPath("~/.ssh/**", canonicalPath("~/.ssh/id_rsa", "/w", { HOME: "/tmp/warden-test-home" }), { HOME: "/tmp/warden-test-home" }), true);
});
