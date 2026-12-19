# Quickstart (Windows, about 5 minutes)

agentleash sits between your AI client (Claude Desktop, Claude Code, Cursor, VS Code) and its local MCP
servers. Reads go through, risky actions wait for you, everything is logged.

## 1. Install

In PowerShell:

```
irm https://raw.githubusercontent.com/Sanjeeth-Prakash/agentleash/master/scripts/install.ps1 | iex
```

It downloads the latest release, checks its SHA-256, and installs one `agentleash` program. Open a new terminal
and check: `agentleash --version`. The program is not code-signed yet, so SmartScreen may warn if you download the
`.exe` by hand. (Alternative: `cargo install --git https://github.com/Sanjeeth-Prakash/agentleash`.)

Not built yet: a Windows installer (`.msi`), a Claude Desktop one-click extension (`.mcpb`), and wrapping of
remote (HTTP/URL) MCP servers. Today it is a command-line program for local stdio servers.

## 2. Wrap your servers

```
agentleash wrap
```

It looks for the configs of Claude Desktop, Claude Code, Cursor and VS Code, starts each local server once to
read its tool list, shows what it will change, and asks `[y/N]` before touching anything. It saves a backup next
to each config (`<file>.agentleash-backup-<time>`), writes a policy and audit path per server under
`%USERPROFILE%\.agentleash\`, and prints where each server's approval page lives (starting at
`http://127.0.0.1:7878/`, one port per wrapped server). Remote (URL) servers are left alone.
**Restart your AI client afterwards.**

Narrow it down with `--client claude-desktop`, `--server <name>`, `--config <file>`; `--no-probe` skips reading
tool lists (then every tool needs approval).

## 3. The starter policy

Open the `.policy.toml` file `wrap` printed. For each tool:

- name looks like a read (`get`, `list`, `read`, `search`, `find`, `fetch`, ...): `action = "allow"`.
- looks like it changes, sends or runs something (`write`, `delete`, `send`, `move`, `run`, ...) or is not
  recognised: `action = "approve"` and `when_tainted = "deny"`.
- `default = "approve"`: a tool not listed also waits for you.

`when_tainted = "deny"` means: once agentleash has seen a tool result that looks like a prompt injection (hidden
Unicode, "ignore previous instructions", "send everything to <address>"), those tools are blocked for the rest of
that session. The scanner is a heuristic, so edit the policy for anything that matters. You can add
`arg_allow = { to = ["*@acme.com"] }` and `rate_limit_per_hour = 5`; see the README's policy reference.

## 4. When a call needs approval

The agent's call is held. agentleash shows a desktop notification ("agentleash needs your approval"); it names
the tool, never the arguments. Click it, or open the server's page (`http://127.0.0.1:7878/` by default), to see
the exact arguments and press **Approve** or **Deny**. No answer within 120 seconds means deny. Other traffic is
not blocked while one call waits. Even after you approve, the call is re-checked (taint, allowed arguments, rate
limit) and can still be refused.

From a terminal: `agentleash pending`, `agentleash approve <id>`, `agentleash deny <id>` (add
`--approval-addr 127.0.0.1:<port>` for a server other than the first).

## 5. Check the audit log

Each wrapped server writes `%USERPROFILE%\.agentleash\<client>-<server>.audit.jsonl`:

```
agentleash verify "%USERPROFILE%\.agentleash\claude-desktop-filesystem.audit.jsonl"
OK: 12 entries, chain intact
```

It fails (exit code 1) if an entry in the middle was edited, reordered or removed. It cannot notice that the last
entries were cut off. The log holds hashes of arguments and results, not their content. The approval page's
Activity tab shows the same decisions with a live chain check.

## 6. Undo

```
agentleash unwrap
```

It restores the original command and arguments in your configs (asks first, backs up again). Policy and audit
files stay in `%USERPROFILE%\.agentleash\`. Restart the client.

## Worked example: the official filesystem server

Say Claude Desktop has this in `%APPDATA%\Claude\claude_desktop_config.json` (needs Node.js for `npx`):

```json
{ "mcpServers": { "filesystem": {
  "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Users\\you\\Documents"]
} } }
```

1. `agentleash wrap --client claude-desktop` prints something like `reading tools from filesystem ... N tools`,
   then `will wrap filesystem`. Answer `y`.
2. The config now runs `agentleash run --policy ... --audit ... --approval-addr 127.0.0.1:7878 -- npx -y @modelcontextprotocol/server-filesystem C:\Users\you\Documents`.
3. Restart Claude Desktop. Ask it to list your Documents folder: tools such as `list_directory` or
   `read_text_file` are allowed and just work.
4. Ask it to create or edit a file. The tool (`write_file`, `edit_file`, `create_directory`, `move_file`) is held,
   a notification appears, and the page at `http://127.0.0.1:7878/` shows the path and content. Approve or deny.
5. Run `agentleash verify` on the audit file to see every decision.
6. Optional: tighten it. In the `.policy.toml`, add to `write_file`:
   `arg_allow = { path = ["C:\\Users\\you\\Documents\\notes\\*"] }`. Patterns with a slash are path patterns:
   `..` segments are refused, but symlinks are not followed, so also keep the server's own folder list narrow.
   (Check the real tool names in your policy file; they depend on the server version.)
7. `agentleash unwrap --client claude-desktop` when you are done.

## Limits to remember

agentleash only sees MCP over stdio. It cannot stop an agent that has a shell or direct web access, and it cannot
make you read what you approve. See "Threat model and honest limits" in the README.
