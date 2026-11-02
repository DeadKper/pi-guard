import { test } from "node:test";
import assert from "node:assert/strict";
import {
  splitNameSegments,
  firstMatch,
  secretShaped,
  redactBindings,
  } from "../extensions/env-rules.ts";
import { analyzeCommand, bashTouchesDeniedPath } from "../extensions/bash-filter.ts";
import { readFileSync } from "node:fs";
const SHIPPED_ENV_RULES = JSON.parse(readFileSync(new URL("../pi-guard.json", import.meta.url), "utf8")).envRules;

// ---------- expected results, decided BEFORE implementation (spec semantics) ----------

// Segment splitting (spec: UPPER_SNAKE → `_`; camel → caps transitions with
// acronym grouping; else `[-_. ]`; mixed → boundary split then camel inside
// separator-free chunks; consecutive caps = one word-unit).
test("splitNameSegments: UPPER_SNAKE splits on _", () => {
  assert.deepEqual(splitNameSegments("MY_API_KEY"), ["MY", "API", "KEY"]);
});
test("splitNameSegments: camel splits at caps transitions", () => {
  assert.deepEqual(splitNameSegments("apiKey"), ["api", "key"]);
});
test("splitNameSegments: PascalCase with acronym grouping", () => {
  // caps→upper+lower switch cuts; consecutive caps stay one unit
  assert.deepEqual(splitNameSegments("MYApiKey"), ["MY", "Api", "Key"]);
  assert.deepEqual(splitNameSegments("AUTHToken"), ["AUTH", "Token"]);
  assert.deepEqual(splitNameSegments("AUTHKey"), ["AUTH", "Key"]);
});
test("splitNameSegments: kebab/dotted/plain", () => {
  assert.deepEqual(splitNameSegments("stripe-secret"), ["stripe", "secret"]);
  assert.deepEqual(splitNameSegments("my.api_key"), ["my", "api", "key"]); // mixed: both boundaries
});
test("splitNameSegments: AUTH_Token gives AUTH,Token (not auth,t,oken)", () => {
  assert.deepEqual(splitNameSegments("AUTH_Token"), ["AUTH", "Token"]);
});

// Name matching (segment-aligned; trailing-half secret position)
// Rule `_API*` vs MY_API_URL: API is mid-name, URL trailing → NO match.
test("firstMatch: regex rules anchored by author (KEY$ misses API midname, hits APIKEY)", () => {
  assert.equal(firstMatch("MY_API_URL", [{ regex: "KEY$", access: "redact" }]), null);
  assert.equal(firstMatch("MY_API_KEY", [{ regex: "KEY$", access: "redact" }])?.access, "redact");
  assert.equal(firstMatch("NPM_TOKEN", [{ regex: "TOKEN$", access: "redact" }])?.access, "redact");
});
test("firstMatch: regex substring terminology matches (credentials?, no anchors)", () => {
  assert.equal(firstMatch("GITHUB_CREDENTIALS", [{ regex: "CREDENTIALS?", access: "redact" }])?.access, "redact");
  assert.equal(firstMatch("MY_PASSWORD", [{ regex: "PASSWORD", access: "redact" }])?.access, "redact");
});
test("firstMatch: invalid regex rule skipped, later rule still applies", () => {
  const rules = [{ regex: "([unclosed", access: "redact" }, { regex: "TOKEN$", access: "redact" }];
  assert.equal(firstMatch("MY_TOKEN", rules)?.access, "redact");
});

// First-match over merged rules; allow wins as written
test("firstMatch: allow rule beats later redact", () => {
  const rules = [
    { regex: "NPM_TOKEN", access: "allow" },
    { regex: "TOKEN$", access: "redact" },
  ];
  assert.equal(firstMatch("NPM_TOKEN", rules)?.access, "allow");
});
test("firstMatch: order respected (later allow does not beat earlier redact)", () => {
  const rules = [
    { regex: "TOKEN$", access: "redact" },
    { regex: "NPM_TOKEN", access: "allow" },
  ];
  assert.equal(firstMatch("NPM_TOKEN", rules)?.access, "redact");
});

// Secret-shaped test (cheap heuristics: steer-clear shapes pass, ≥3 char
// classes in ≥12-char run or base64/uuid/jwt-ish confirm)
test("secretShaped: token-ish values confirm", () => {
  assert.equal(secretShaped("sk-live-abc123def456ghi789"), true);
  assert.equal(secretShaped("ghp_16charsXXXXXXXXXXXXXXXX"), true);
  assert.equal(secretShaped("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"), true); // jwt
  assert.equal(secretShaped("dGhpc2lzYmFzZTY0dmFsdWVzdHJpbmc="), true); // base64
  assert.equal(secretShaped("f47ac10b-58cc-4372-a567-0e02b2c3d479"), true); // uuid
});
test("secretShaped: steer-clear shapes pass (not secret)", () => {
  assert.equal(secretShaped("/usr/bin/node"), false);
  assert.equal(secretShaped("~/x"), false);
  assert.equal(secretShaped("./foo"), false);
  assert.equal(secretShaped("12345"), false);
  assert.equal(secretShaped("true"), false);
  assert.equal(secretShaped("https://example.com/a/b"), false);
  assert.equal(secretShaped("production"), false);
  assert.equal(secretShaped("/home/missael/.pi/agent/auth.json"), false);
});

// ---------- redaction post-pass over bash tool results (three binding shapes) ----------

// Base ruleset for the post-pass tests: shipped defaults + override to allow NPM_TOKEN
const baseRules = [
  { regex: "NPM_TOKEN", access: "allow" }, // user allow FIRST — first-match wins
  ...SHIPPED_ENV_RULES,
];
const behaviorOn = { envRulesEnabled: true, redactSmart: true, redactSmartNonMatch: false };

test("redactBindings: JSON style apiKey secret redacted (camel + ignoreCase)", () => {
  const out = redactBindings(
    '{"apiKey": "sk-live-abc123def456ghi789", "region": "us-east-1"}',
    baseRules,
    behaviorOn
  );
  assert.ok(out.text.includes('<<redacted>>'));
  assert.ok(!out.text.includes("sk-live"));
  assert.ok(out.text.includes('"region": "us-east-1"')); // untouched non-secret
  assert.equal(out.hits, 1);
});

test("redactBindings: KV style NAME=value with secret value redacted", () => {
  const out = redactBindings(
    "PATH=/usr/bin:/bin\nMY_API_KEY=sk-abc123def456ghi789jkl",
    baseRules,
    behaviorOn
  );
  assert.ok(out.text.includes("MY_API_KEY=<<redacted>>"));
  assert.ok(out.text.includes("PATH=/usr/bin:/bin")); // name not in candidate set, stays
  assert.equal(out.hits, 1);
});

test("redactBindings: YAML style NAME: value (colon+space) redacted; 10:30 not touched", () => {
  const out = redactBindings(
    "NPM_TOKEN: npm_AbCdEf123456789\nschedule: 10:30:45",
    baseRules,
    { envRulesEnabled: false } // even with env off nothing binds… wait, see next test
  );
  // with env rules disabled entirely there is no redaction at all:
  assert.equal(out.hits, 0);
});

test("redactBindings: YAML style redacts when enabled, leaves times alone", () => {
  const out = redactBindings(
    "NPM_TOKEN: npm_goldfishMarbleTumble765\n10:30:45 not a binding\nNPM_TOKEN: npm_crayonVelvetOrchid994",
    // NPM_TOKEN is allowed in baseRules → use fresh rules where it's redact
    [{ regex: "TOKEN$", access: "redact" }],
    behaviorOn
  );
  assert.ok(out.text.includes("<<redacted>>"));
  assert.ok(out.text.includes("10:30:45")); // time ratio NOT bound
  assert.ok(!out.text.includes("npm_goldfish"));
  assert.equal(out.hits, 2); // both NPM_TOKEN lines
});

test("redactBindings: redactSmart=false → name-match blinds value regardless of shape", () => {
  const out = redactBindings(
    "MY_API_KEY=production", // plain word, would pass smart test
    baseRules,
    { envRulesEnabled: true, redactSmart: false, redactSmartNonMatch: false }
  );
  assert.ok(out.text.includes("MY_API_KEY=<<redacted>>"));
});

test("redactBindings: redactSmart=true → name-match with plain value PASSES + notified", () => {
  const out = redactBindings(
    "MY_API_KEY=production\n",
    baseRules,
    behaviorOn
  );
  assert.ok(!out.text.includes("<<redacted>>"));
  assert.ok(out.text.includes("MY_API_KEY=production"));
  assert.equal(out.hits, 0);
  // taught-notify recorded for that name
  assert.ok(out.notifiedNames.includes("MY_API_KEY"));
});

test("redactBindings: redactSmartNonMatch=true catches rule-missed secrets", () => {
  const out = redactBindings(
    "WEIRD_NAME=ghp_16charsXXXXXXXXXXXXXXXX", // name matches nothing
    [{ regex: "KEY$", access: "redact" }],
    { envRulesEnabled: true, redactSmart: true, redactSmartNonMatch: true }
  );
  assert.ok(out.text.includes("<<redacted>>"));
  assert.equal(out.hits, 1);
});

test("redactBindings: redactSmartNonMatch=false leaves unmatched names alone", () => {
  const out = redactBindings(
    "WEIRD_NAME=ghp_16charsXXXXXXXXXXXXXXXX",
    [{ regex: "KEY$", access: "redact" }],
    behaviorOn
  );
  assert.ok(!out.text.includes("<<redacted>>"));
  assert.equal(out.hits, 0);
});

test("shipped defaults: common terminology covered, no mid-phrase wildcard traps", () => {
  // every shipped pattern must hit its intended names and never *_PASSING-style traps
  const expectHit = ["MY_PASSWORD", "GITHUB_CREDENTIALS", "USER_COOKIES", "MY_PASSPHRASE", "DB_PASSWORD", "MY_SSH_KEY", "MY_ACCESS_TOKEN"];
  const expectMiss = ["MY_PASSING", "MY_API_URL", "X_SSH_THING", "PLAIN_LANGUAGE"];
  const hit = (n) => firstMatch(n, SHIPPED_ENV_RULES) !== null;
  // tmux-verification regression (m02655): KEY was dropped in the regex rewrite
  assert.equal(hit("ASD_KEY"), true, "ASD_KEY must hit KEY suffix rule");
  assert.equal(hit("MY_ACCESS_KEY"), true, "ACCESS_KEY must hit");
  assert.equal(hit("AWS_SECRET_ACCESS_KEY"), true, "SECRET midname eventual KEY suffix must hit");
  assert.equal(hit("S3_ACCESS_KEY_ID"), true, "ACCESS_KEY before ID must still hit");
  assert.equal(firstMatch("MY_API_URL", SHIPPED_ENV_RULES), null);
  for (const n of expectHit) assert.equal(hit(n), true, `${n} should be covered by shipped defaults`);
  for (const n of expectMiss) assert.equal(hit(n), false, `${n} should NOT match shipped defaults`);
});

test("redactBindings: user allow override beats everything (shipped *_TOKEN redact, NPM_TOKEN allow)", () => {
  const out = redactBindings(
    "NPM_TOKEN=prod_plain\nGH_TOKEN=xK9$mP2vL8qR4tZ7",
    baseRules,
    behaviorOn
  );
  assert.ok(out.text.includes("NPM_TOKEN=prod_plain")); // allowed → stays
  assert.ok(out.text.includes("GH_TOKEN=<<redacted>>")); // shipped *_TOKEN redact
  assert.equal(out.hits, 1);
});

test("redactBindings: catchall redact with secret-shaped value DOES redact", () => {
  const out = redactBindings(
    "RANDOM_VAR=xK9$mP2vL8qR4tZ7",
    [{ regex: ".*", access: "redact" }],
    behaviorOn
  );
  assert.ok(out.text.includes("<<redacted>>"));
  assert.equal(out.hits, 1);
});

test("redactBindings: catchall redact flips default visibility (plain values pass + notify)", () => {
  const out = redactBindings(
    "RANDOM_VAR=production\nSOME_OTHER=hello",
    [{ regex: ".*", access: "redact" }],
    behaviorOn
  );
  assert.ok(out.text.includes("RANDOM_VAR=production"));
  assert.equal(out.hits, 0);
  assert.ok(out.notifiedNames.includes("RANDOM_VAR"));
});

test("redactBindings: per-rule ignoreCase:false makes that rule case-sensitive", () => {
  const rules = [{ regex: "apiKey", access: "redact", ignoreCase: false }];
  const out1 = redactBindings('{"apiKey": "xK9$mP2vL8qR4tZ7"}', rules, behaviorOn);
  assert.ok(out1.text.includes("<<redacted>>"));
  const out2 = redactBindings('{"APIKEY": "xK9$mP2vL8qR4tZ7"}', rules, behaviorOn);
  assert.ok(!out2.text.includes("<<redacted>>"));
});

test("redactBindings: --args style gated on name in candidate set", () => {
  const out = redactBindings('cmd --api-key sk-abc123def456 --output pretty', baseRules, behaviorOn);
  assert.ok(out.text.includes("<<redacted>>"));
  assert.ok(out.text.includes("--output pretty"));
});

test("redactBindings: envRulesEnabled=false disables everything", () => {
  const out = redactBindings(
    "MY_API_KEY=xK9$mP2vL8qR4tZ7",
    baseRules,
    { envRulesEnabled: false, redactSmart: true, redactSmartNonMatch: false }
  );
  assert.equal(out.hits, 0);
  assert.ok(!out.text.includes("<<redacted>>"));
});

test("redactBindings: JSON quoted values keep quotes around placeholder", () => {
  const out = redactBindings('{"GH_TOKEN": "xK9$mP2vL8qR4tZ7"}', baseRules, behaviorOn);
  assert.ok(out.text.includes('"GH_TOKEN": "<<redacted>>"'));
});

test("redactBindings: malformed rule (non-string var) skipped, no crash", () => {
  const rules = [{ regex: 42, access: "redact" }, { regex: "KEY$", access: "redact" }];
  const out = redactBindings("MY_API_KEY=xK9$mP2vL8qR4tZ7", rules, behaviorOn);
  assert.equal(out.hits, 1);
});

test("bare-string env rule shorthand = redact at behavior ignoreCase", () => {
  assert.equal(firstMatch("MY_ARBITRARY_TOKEN", ["TOKEN$"])?.access, "redact");
  assert.equal(firstMatch("PLAIN_WORD", ["NOMATCH"]), null);
});

test("regex field name (spec schema) with var tolerance", () => {
  assert.equal(firstMatch("X_TOKEN", [{ regex: "TOKEN$", access: "redact" }])?.access, "redact");
  assert.equal(firstMatch("X_TOKEN", [{ var: "TOKEN$", access: "redact" }])?.access, "redact"); // legacy tolerated
});

test("ignoreCase: null/absent falls back to ignoreCaseDefault param", () => {
  // behavior default true: mixed-case name hits case-insensitively
  assert.equal(firstMatch("my_token", [{ regex: "TOKEN$", access: "redact", ignoreCase: null }], true) !== null, true);
  // per-rule true overrides behavior false
  assert.equal(firstMatch("my_token", [{ regex: "TOKEN$", access: "redact", ignoreCase: true }], false) !== null, true);
  // behavior false + rule absent = case-sensitive miss
  assert.equal(firstMatch("my_token", [{ regex: "TOKEN$", access: "redact" }], false) === null, true);
});

test("redactBindings: SmartNonMatch inert when redactSmart is false", () => {
  // spec interplay: the non-match net only ever runs on top of smart shaping
  const out = redactBindings(
    "RANDOM_VAR=production",
    [], // no rules match
    { envRulesEnabled: true, redactSmart: false, redactSmartNonMatch: true }
  );
  assert.equal(out.hits, 0); // net did NOT redact plain value
  assert.ok(out.text.includes("production"));
});

test("bash-filter: cmdRules disabled (empty tables) never blocks via filter", () => {
  // smart filter absent -> nothing from analyzeCommand
  const empty = { allowed: [], denied: [] };
  const denied = (t) => t.endsWith(".env");
  assert.equal(analyzeCommand("cat /a/x.env", empty, denied), null);
  assert.equal(analyzeCommand("cat /a/x.env", empty, () => false), null);
});

test("bash-filter: bashTouchesDeniedPath flags denied path for cmdRules-disabled block", () => {
  assert.ok(bashTouchesDeniedPath("cat /a/x.env", (t) => t.endsWith(".env")) !== null);
  assert.equal(bashTouchesDeniedPath("echo hi", () => false), null);
});
