import { test } from "node:test";
import assert from "node:assert/strict";
import { tokenizeCommand, readerHit, writerHit } from "../extensions/bash-filter.ts";

const isPath = (tok) => tok === "/x/secret.env" || tok === "/x/auth.json";

test("reader + denied path hits", () => {
	assert.match(String(readerHit(["cat", "/x/secret.env"], isPath)), /secret/);
	assert.match(String(readerHit(["grep", "KEY", "/x/secret.env"], isPath)), /secret/);
	assert.match(String(readerHit(["head", "-n", "5", "/x/auth.json"], isPath)), /auth/);
	assert.match(String(readerHit(["base64", "/x/secret.env"], isPath)), /secret/);
	assert.match(String(readerHit(["source", "/x/secret.env"], isPath)), /secret/);
});

test("non-content tools touching the path pass", () => {
	assert.equal(readerHit(["wc", "-l", "/x/secret.env"], isPath), null);
	assert.equal(readerHit(["stat", "/x/auth.json"], isPath), null);
	assert.equal(readerHit(["sha256sum", "/x/secret.env"], isPath), null);
	assert.equal(readerHit(["touch", "/x/secret.env"], isPath), null);
});

test("plain input redirection alone is not content disclosure", () => {
	assert.equal(readerHit(["wc", "-l", "<", "/x/secret.env"], isPath), null);
});

test("input redirection with a reader is caught", () => {
	assert.match(String(readerHit(["cat", "<", "/x/secret.env"], isPath)), /secret/);
});

test("command substitution with a reader is caught by token scan", () => {
	const toks = tokenizeCommand("echo $(cat /x/secret.env)");
	assert.match(String(readerHit(toks, isPath)), /secret/);
});

test("quote stripping keeps paths intact", () => {
	const toks = tokenizeCommand('cat "/home/u/my .env"');
	assert.deepEqual(toks, ["cat", "/home/u/my .env"]);
});

test("writer redirection operand", () => {
	assert.match(String(writerHit(["echo", "x", ">>", "/x/auth.json"], isPath)), /auth/);
	assert.match(String(writerHit(["echo", "x", ">", "/x/auth.json"], isPath)), /auth/);
});

test("writer words", () => {
	assert.match(String(writerHit(["tee", "/x/auth.json"], isPath)), /auth/);
	assert.match(String(writerHit(["rm", "-rf", "/x/auth.json"], isPath)), /auth/);
	assert.match(String(writerHit(["cp", "/tmp/putty", "/x/auth.json"], isPath)), /auth/);
});

test("non-writers touching denied paths pass", () => {
	assert.equal(writerHit(["cat", "/x/auth.json"], isPath), null);
	assert.equal(writerHit(["stat", "/x/auth.json"], isPath), null);
});

test("unrelated reader words don't trigger without a denied path", () => {
	assert.equal(readerHit(["cat", "/tmp/ok.txt"], isPath), null);
	assert.equal(writerHit(["echo", "x", ">>", "/tmp/ok.txt"], isPath), null);
});

test("pip install foo is untouched", () => {
	const toks = tokenizeCommand("pip install foo");
	assert.equal(readerHit(toks, isPath), null);
	assert.equal(writerHit(toks, isPath), null);
});

test("attached redirection creates operator + operand tokens", () => {
	const toksNoSpace = tokenizeCommand("echo x>>/x/auth.json");
	assert.ok(toksNoSpace.includes(">") || toksNoSpace.includes(">>"));
	assert.ok(toksNoSpace.includes("/x/auth.json"));
});

test("no-space redirection hits via split tokens", () => {
	const toks = tokenizeCommand("cat <~/x/secret.env");
	const is = (t) => t === "/x/secret.env" || t === "~/x/secret.env" || t === "/x/auth.json";
	assert.match(String(readerHit(toks, is)), /secret/);
	assert.match(String(writerHit(tokenizeCommand("echo x>/x/auth.json"), is)), /auth/);
});

test("dd if=/x/.env caught via = split", () => {
	const is = (t) => t === "/x/.env";
	assert.match(String(writerHit(tokenizeCommand("dd if=/x/.env of=/tmp/d"), is)), /env/);
});
