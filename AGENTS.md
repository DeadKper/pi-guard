# pi-warden — agent instructions

## Safety & tool use in this repo's work
- Small, bounded commands only. One purpose per command. No session-dependent compounding.
- Before running a probe against the warden logic, pick the denied-path callback (`isPath`) deliberately — a too-generous `is` (`() => true`) makes every token look like a path and produces misleading results.
- When the user asks for a list/proposal (allowed/denied/prefix tables, rules, patterns), print it — do not apply it. Wait for approval per item or per tier before editing the template.

## Scope discipline
- When updating user-visible guidance (bypass lists, reason strings, README tables), grep the repo for stale references to old behavior/list members before declaring the update done.

## Test commands
- Full suite: `node --test test/`; never just the touched test.
