# Security policy

AgentLeash is a security tool, so reports about it are taken seriously.

## Reporting a vulnerability

Please report privately. Do **not** open a public issue for a vulnerability.

1. Go to the repository on GitHub: https://github.com/Sanjeeth-Prakash/agentleash
2. Open the **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting).
3. Describe what you found, the version (`agentleash --version`), your operating system, and the smallest
   policy and message sequence that reproduces it.

This is a small project. Responses and fixes are best effort, with no promised timelines.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| anything older or unreleased branches | no |

## In scope

A report is in scope if it shows that, with a valid policy:

- **Policy bypass:** a `tools/call` reaches the tool server without being judged by the policy (for example
  through a batch, malformed or duplicated JSON keys, odd encodings, or a message the proxy forwards unchecked).
- **Approval bypass:** a call marked `approve` runs without a human decision, runs after a deny or timeout, or
  skips the re-check of taint, `arg_allow` and rate limits after approval.
- **`arg_allow` bypass:** a value that should not match a pattern does match (for example a second recipient
  smuggled through `*`, or a `..` path escape in a path pattern).
- **Audit tampering that goes undetected in the middle:** editing, reordering or deleting entries other than the
  trailing ones, such that `agentleash verify` still says the chain is intact.
- **Approval page abuse:** a web page on another origin, or another host name, being able to approve or deny calls.
- Anything else that lets a call skip the policy, or that makes AgentLeash fail open instead of closed.

## Documented limitations (not vulnerabilities)

These are described in the README under "Threat model and honest limits". Reports that only restate them
will be closed with a pointer there:

- The injection scanner is a heuristic tripwire. Rephrased text, paraphrases, look-alike letters, base64, or a
  phrase split across two separate results can evade it. The policy rules are the real protection.
- AgentLeash only sees MCP over stdio. A shell, direct HTTP requests or any other route the agent has is not covered.
  Remote (HTTP) MCP servers are not wrapped yet.
- The audit log detects tampering but cannot prove completeness: removing the last entries leaves a valid chain.
- The audit hashes are unkeyed. Someone who can rewrite the whole file can forge a consistent chain, and a plain
  SHA-256 lets guesses about arguments be checked.
- The approval page is local only, but anyone with access to your machine's loopback interface can use it.
  Approval ids are sequential.
- AgentLeash does not judge the meaning of an approval: approving a malicious call without reading it is not a bug.
- `arg_allow` only checks the arguments you list. Unlisted arguments (such as `bcc`) are not constrained.
- Path rules are checked on the text, not on the disk: symlinks and short names are not resolved.
- Taint and rate limits last for one AgentLeash process; reconnecting starts a fresh session.
- The Windows program is not code-signed yet.

## What the downloads are

The Windows programs are not code-signed, so Windows SmartScreen may warn about them. `SHA256SUMS.txt` is
published next to each release and the installers check it, but it comes from the same place as the download,
so it guards against corruption, not against a compromised release. From v0.2.3 each release file also has a
GitHub build attestation. To check a download, run `gh attestation verify <file> -R Sanjeeth-Prakash/agentleash`.
Get releases only from this repository.

## Scope

AgentLeash judges `tools/call` requests only. Other MCP requests (`resources/read`, `prompts/get`,
`completion/complete`) are passed through unchanged, so a server that exposes data as resources is not covered.
The approval server needs a per-run secret that is stored in your user profile, so malware running as you can
still read it.
