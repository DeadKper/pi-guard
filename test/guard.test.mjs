import { test } from "node:test";
import assert from "node:assert/strict";
import { blockReason } from "../extensions/guard.ts";

const deny = { pattern: "~/.pi/agent/auth.json", access: "deny" };
const denyReason = { pattern: "**/.env*", access: "deny", reason: "dotenv files hold secrets" };

test("reason carries denial, path, hardening", () => {
	const r = blockReason(deny, "read", "/home/u/.pi/agent/auth.json");
	assert.match(r, /Blocked/);
	assert.match(r, /auth\.json/);
	assert.match(r, /Do not attempt to bypass/);
	assert.match(r, /do not ask the user to disable/);
	assert.match(r, /ask the user/i);
});

test("per-rule reason included when present", () => {
	assert.match(blockReason(denyReason, "read", "/p/.env"), /dotenv files hold secrets/);
});

test("reader kind adds non-content alternative", () => {
	assert.match(blockReason(denyReason, "reader", "/p/.env"), /wc -l/);
});

test("writer kind says ask the user to edit", () => {
	assert.match(blockReason(deny, "writer", "/x/auth.json"), /edit/);
});
