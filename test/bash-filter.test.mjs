import { test } from "node:test";
import assert from "node:assert/strict";
import { statements, analyzeStatement, tokenizeCommand } from "../extensions/bash-filter.ts";

const is = (t) => t === "/x/secret.env" || t === "~/x/secret.env" || t === "/x/auth.json" || t === "/x/secret.env.gpg";

const CMDS = {
	allowed: [{ cmd: "wc" }, { cmd: "sha256sum" }, { cmd: "md5sum" }, { cmd: "grep", opts: ["-q"] }],
	denied: [
		{ cmd: "cat" }, { cmd: "head" }, { cmd: "tail" }, { cmd: "less" }, { cmd: "more" },
		{ cmd: "xxd" }, { cmd: "base64" }, { cmd: "hexdump" }, { cmd: "strings" },
		{ cmd: "sed" }, { cmd: "awk" }, { cmd: "grep" }, { cmd: "rg" },
		{ cmd: "source" }, { cmd: "." },
		{ cmd: "tee" }, { cmd: "truncate" }, { cmd: "rm" }, { cmd: "shred" }, { cmd: "mv" }, { cmd: "cp" },
		{ cmd: "touch" }, { cmd: "install" }, { cmd: "dd" },
	],
};

test("reader command + denied path → block(kind reader)", () => {
	assert.equal(analyzeStatement(["cat", "/x/secret.env"], CMDS, is)?.kind, "reader");
	assert.equal(analyzeStatement(["grep", "KEY", "/x/secret.env"], CMDS, is)?.kind, "reader");
});

test("allowed command table wins: wc passes, grep -q passes", () => {
	assert.equal(analyzeStatement(["wc", "-l", "/x/secret.env"], CMDS, is), null);
	assert.equal(analyzeStatement(["sha256sum", "/x/secret.env"], CMDS, is), null);
	assert.equal(analyzeStatement(["grep", "-q", "KEY", "/x/secret.env"], CMDS, is), null);
});

test("unlisted commands are neutral and pass", () => {
	assert.equal(analyzeStatement(["stat", "/x/secret.env"], CMDS, is), null);
	assert.equal(analyzeStatement(["python3", "-c", "x"], CMDS, is), null);
});

test("writer commands → block(kind writer)", () => {
	assert.equal(analyzeStatement(["tee", "/x/auth.json"], CMDS, is)?.kind, "writer");
	assert.equal(analyzeStatement(["rm", "-rf", "/x/auth.json"], CMDS, is)?.kind, "writer");
	assert.equal(analyzeStatement(["echo", "x", ">", "/x/auth.json"], CMDS, is)?.kind, "writer");
	assert.equal(analyzeStatement(["echo", "x", ">>", "/x/auth.json"], CMDS, is)?.kind, "writer");
	assert.equal(analyzeStatement(tokenizeCommand("echo x>/x/auth.json"), CMDS, is)?.kind, "writer");
});

test("attached redirection tokens ok: cat <~/x/secret.env and wc -l< ~/x", () => {
	assert.equal(analyzeStatement(["cat", "<", "~/x/secret.env"], CMDS, is)?.kind, "reader");
	assert.equal(analyzeStatement(["wc", "-l<", "/x/secret.env"], CMDS, is), null);
});

test("no denied path → null regardless of commands", () => {
	assert.equal(analyzeStatement(["cat", "/tmp/ok"], CMDS, is), null);
});

test("statements splits on ;/&&/|| and pipes", () => {
	assert.deepEqual(statements("cat /x/secret.env | wc -l"), [["cat", "/x/secret.env"], ["wc", "-l"]]);
	assert.deepEqual(statements("cat /a; grep . /b"), [["cat", "/a"], ["grep", ".", "/b"]]);
	assert.deepEqual(statements("stat /a && wc -l /b"), [["stat", "/a"], ["wc", "-l", "/b"]]);
});

test("subshell readers are still caught ($(...))", () => {
	const st = ["echo", "$(cat", "/x/secret.env)"];
	assert.equal(analyzeStatement(st, CMDS, is)?.kind, "reader");
});

test("dd if=/x/.env is a writer", () => {
	assert.equal(analyzeStatement(["dd", "if=/x/auth.json", "of=/tmp/o"], CMDS, is)?.kind, "writer");
});

test("prefixes from tables skip to real command", () => {
	const T = { allowed: [{ cmd: "wc" }], denied: [{ cmd: "cat" }], prefixes: ["sudo", "doas"] };
	assert.equal(analyzeStatement(["sudo", "cat", "/x/secret.env"], T, is)?.kind, "reader");
	assert.equal(analyzeStatement(["doas", "wc", "/x/secret.env"], T, is), null);
});

test("gpg --verify allowed, gpg denied (plaintext-decryption excluded)", () => {
	const T = {
		allowed: [{ cmd: "gpg", opts: ["--verify", "--check-sig", "--fingerprint"] }],
		denied: [{ cmd: "gpg" }],
	};
	assert.equal(analyzeStatement(["gpg", "--verify", "/x/secret.env.gpg"], T, is), null);
	assert.equal(analyzeStatement(["gpg", "--verify", "--fingerprint", "/x/secret.env.gpg"], T, is), null);
	assert.equal(analyzeStatement(["gpg", "-d", "/x/secret.env.gpg"], T, is)?.kind, "reader");
	assert.equal(analyzeStatement(["gpg", "/x/secret.env.gpg"], T, is)?.kind, "reader");
});

test("bundled short options count as opts present (-wq contains -q)", () => {
	const T = {
		allowed: [{ cmd: "grep", opts: ["-q"] }],
		denied: [{ cmd: "grep" }],
	};
	assert.equal(analyzeStatement(["grep", "-wq", "KEY", "/x/secret.env"], T, is), null);
	assert.equal(analyzeStatement(["grep", "-nq", "KEY", "/x/secret.env"], T, is), null);
	assert.equal(analyzeStatement(["grep", "-qn", "KEY", "/x/secret.env"], T, is), null);
	assert.equal(analyzeStatement(["grep", "-q", "KEY", "/x/secret.env"], T, is), null);
});

test("bundling only applies to single-letter wanted opts", () => {
	const T = {
		allowed: [{ cmd: "find", opts: ["-print"] }, { cmd: "grep", opts: ["-q"] }],
		denied: [{ cmd: "find" }, { cmd: "grep" }],
	};
	assert.equal(analyzeStatement(["find", "-printall", "/x/secret.env"], T, is)?.kind, "reader"); // -print all != -print
	assert.equal(analyzeStatement(["find", "-prx", "/x/secret.env"], T, is)?.kind, "reader"); // -pr is not -print
	assert.equal(analyzeStatement(["grep", "-wq", "KEY", "/x/secret.env"], T, is), null); // single-letter wanted bundles
});

test("stacked wrappers + env assignments resolve headless never-block/never-cat through prefix loop", () => {
	const T = {
		allowed: [{ cmd: "grep", opts: ["-q"] }, "grep"],
		denied: [{ cmd: "cat" }, { cmd: "head" }],
		prefixes: ["timeout", "env", "sudo", "nice"],
	};
	// env assignment alone before denied cmd
	assert.ok(analyzeStatement(["FOO=1", "cat", "/x/secret.env"], T, is), "ASD=dsa cat …");
	// stacked: timeout (numeric arg) + env (VAR=vals) then real cmd
	assert.ok(analyzeStatement(["timeout", "30", "env", "A=b", "B=c", "cat", "/x/secret.env"], T, is), "timeout 30 env a=1 cat …");
	assert.ok(analyzeStatement(["sudo", "-u", "me", "cat", "/x/secret.env"], T, is), "sudo opts then cmd ");
	// options consumed as wrapper args, then cmd resolves
	assert.ok(analyzeStatement(["timeout", "-k", "5", "30", "head", "/x/secret.env"], T, is), "timeout opts");
	// wrapper only, no real command
	assert.equal(analyzeStatement(["timeout", "30"], T, is), null);
});
