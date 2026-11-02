# SDD ledger — plan: docs/superpowers/plans/2026-10-31-pi-guard.md
Task 0 (pre-flight): T4 consumes T1 expandPattern/matchPath, T2 readerHit(+`<` input-redirect counted as reader), T3 loadRules/Rule, T4 blockReason — names consistent; Ruling: `<` input-redirect reader semantics live inside readerHit; cost if wrong: `wc -l < f` would leak-allow. Fresh repo, empty history → no worktree/branch isolation needed (ruling).
Task 1: complete (patterns) 
Task 2: complete (bash-filter)
Task 3: complete (config overlays+consent)
Task 4: complete (guard.ts+defaults)
Task 5: complete (README/manifest)
Rulings: (1) decide() interface on loadRules result is what T4 consumes (plan text said matchVerifiedPath; same role, simpler API). (2) `<` input redirect counted as reader inside readerHit. (3) leading-slash stripped on both pattern and path sides so $VAR components match absolute paths. (4) repo has no prior history → no worktree/branch isolation.
Final review: fresh reviewer (del_mvx0oadl_zs7u) — 3 Critical, 5 Important fixed in one pass (test-first, 43/43 green); deferred minors below.
Final: fixed C1/C3/C6a target canonicalization — tests "target-side expansion defeats the literal bypass", "canonical target expansion" RED→GREEN, suite 43/43
Final: fixed C2 allow-rules dead — guard.ts rewired to first-match via config.firstMatch; tests "firstMatch allow before deny"
Final: fixed C6b attached redirection — tokenize splits <> operators; tests RED→GREEN
Final: fixed I4 fallback crash — loadDefaults fallback, defaults always protect
Final: fixed I5 regex: — reserved per spec, dropped at load with warning
Final: fixed I7 missing-var warnings at load — dropped rule + notify
Final: fixed I8 brace bodies — expandBraces cartesian
Final: minor (deferred): dd if= fixed via =-split; escaped/quote-spliced paths remain accepted gaps (README documented)
Final: minor (deferred): registry glob matching both lists → allowed wins silently (documented behavior)
Final: minor (deferred): no pre-compilation of globs at load (perf; fine at this scale)
Final: minor (deferred): symlink/realpath not resolved — spec gap, needs a spec decision
Final: minor (deferred): case-sensitive matching — README documented

Final: fixed teaching-reason contradiction — plain <path was blocked though the reason suggests wc -l <path; readerHit < branch removed (findings: live acceptance test); suite 44/44
Task 6 (cmd-table): Ruling — replace hardcoded reader/writer word lists with guard-cmds.json tables (allowed/denied, opts = any-of match, allowed > denied > unlisted=passthrough); default template copied to global on first run, global is user-owned thereafter. Reason: user chose command-rule extensibility over hidden lists; cost if wrong: unknown-command default-pass could leak via an unlisted reader (documented non-goal: accidental leaks only).
