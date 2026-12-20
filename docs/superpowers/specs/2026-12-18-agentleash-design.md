# AgentLeash: a policy and approval gateway for AI agents (design)

Working name: `agentleash` (free on crates.io). Status: approved by Sanjeeth in conversation ("Ok start building"), 2026-12-18.

## Intent and why
Sanjeeth is a fresher AI engineer who wants a portfolio project in Rust that few people have built. Research showed the "AI scheduling assistant", "private doc RAG", "WhatsApp small-business bot", "meeting action tracker" and "notice explainer" ideas are all crowded. MCP security gateways exist as a handful of early projects; none found combines human approval, prompt-injection checks and a tamper-evident audit log in Rust. This is also the safety layer the original autonomous-scheduling-assistant idea needs.

## What it is
A Rust proxy that sits between an AI agent (any MCP client) and its MCP tool servers. Every tool call and every tool result passes through it.

1. **Policy engine**: TOML policy per tool: allow / deny / require human approval, argument constraints (e.g. allowed recipient domains), rate limits.
2. **Injection checker**: scans tool *results* (untrusted content) for injection signs (invisible Unicode, "ignore previous instructions" patterns, etc.) and tags the session as tainted.
3. **Taint-aware rules**: a policy can say "after untrusted content was read, `send_email` needs approval or is blocked".
4. **Approval queue**: held calls wait for a human decision through a small local web page and a CLI.
5. **Audit log**: append-only JSONL, hash-chained so tampering is detectable; `verify` command.

## Goals
- Works with any MCP stdio server and client without changing either.
- Single small binary, runs locally.
- A reproducible demo: same malicious email, agent leaks data without the gateway, is stopped with it.
- Clean, tested, documented code suitable for a portfolio and a public GitHub repo.

## Non-goals (v1)
- Not a perfect injection detector; heuristics only. Policy rules are the real protection and the docs say so.
- No multi-user auth, no cloud hosting, no HTTP/SSE MCP transport (stdio only first).
- No GUI beyond the minimal approval page.

## Anti-goals
- A gateway that silently fails open. On any internal error the default is deny.
- Logging secrets or full offending content in the audit log (record rule ids and hashes).

## Approaches considered
- **A. Stdio MCP proxy (chosen):** wraps a tool server command; agent launches `agentleash -- <server cmd>`. Simplest, works with Claude Desktop/Code style configs, fits "light".
- B. Network HTTP/SSE gateway: more general, more moving parts (auth, TLS); later.
- C. Library embedded in an agent framework: less reusable, ties to one framework.

## Constraints and decisions
- Language: Rust (stable, cargo 1.100 present on machine). Crates likely: tokio, serde/serde_json, toml, axum (approval page), sha2, clap, tracing. These are my calls.
- Protocol: MCP JSON-RPC 2.0 over stdio, message framing per the MCP spec; the builder must read the current spec.
- License: MIT (my call; user said any license is fine).

## Left to the builder
Exact policy schema details, injection heuristics list, approval UI look, test fixtures, README and demo script.

## Milestones
1. Transparent stdio proxy (passes messages unchanged) with tests.
2. Policy engine (allow/deny) on `tools/call`.
3. Audit log with hash chain and `verify`.
4. Approval queue (CLI, then web page).
5. Injection checker and taint-aware rules.
6. Demo with a malicious-email scenario; README.
