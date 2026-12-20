# Contributing

Thanks for helping. AgentLeash is a small Rust program; keep changes small and tested.

## Build and test

```
cargo build
cargo test                     # unit tests plus end-to-end tests that use a fake MCP server (examples/fake_server.rs)
cargo clippy -- -D warnings
```

CI (`.github/workflows/ci.yml`) runs `cargo test --locked` on **Windows, Linux and macOS** for every push to
`master` and every pull request, one test file at a time. Code that touches processes, paths or notifications
must work on all three (see the `#[cfg(windows)]` / `#[cfg(target_os = "macos")]` blocks in `src/`).

## Test-driven, please

Write a failing test first, then the code that makes it pass. Bug fixes need a test that fails without the fix.
Tests live in `tests/*.rs` (one file per area: `policy.rs`, `inject.rs`, `audit.rs`, `proxy_*.rs`, `e2e_*.rs`,
`wrap.rs`, ...), with small unit tests inside `src/` where a function is private (for example `glob_match`).
Security-relevant behaviour (a way around the policy, approval or audit chain) needs a test that tries the attack.

## Conventions seen in the code

- **Fail closed.** On a bad policy, unreadable audit log, unanswered approval or unknown tool, deny.
- **Stdout belongs to MCP.** Logs and messages for humans go to stderr in `run`.
- **Never log content.** The audit log stores SHA-256 hashes, not arguments or results; notifications name only
  the tool, never the arguments.
- `anyhow` for errors, `serde` with `deny_unknown_fields` for the policy file, short `///` comments that say why.
- Keep the README honest: if a limit exists, say so in "Threat model and honest limits".

## Adding a policy rule

Rules are fields on `ToolRule` in `src/policy.rs` (`action`, `arg_allow`, `rate_limit_per_hour`, `when_tainted`).
To add one: add the field, enforce it in `Policy::evaluate` (remember the `AfterApproval` re-check), add tests in
`tests/policy.rs` and `tests/proxy_policy.rs`, and update the "Policy reference" in the README and `policy.example.toml`.

## Adding a scanner phrase

The injection scanner is `src/inject.rs`. Phrase lists are constants inside `has_instruction_override` and
`has_exfil_request` (and the hidden-character ranges in `is_hidden`). Add the phrase, then add a test in
`tests/inject.rs` for the new hit **and** one for a harmless sentence that must not trigger it. Remember it is a
heuristic: it should never be the only protection.

## Starter policy words

`agentleash wrap` classifies tool names by the word lists `RISKY` and `SAFE` in `src/wrap.rs`; anything risky or
unknown needs approval. Changes there need a test in `tests/wrap.rs`.

## Pull requests

Fill in the pull request template. Do not include secrets, real audit logs or personal config files.
Report security problems privately: see `SECURITY.md`.
