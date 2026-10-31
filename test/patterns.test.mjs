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
