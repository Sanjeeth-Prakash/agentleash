//! TOML policy: which tool calls are allowed, denied, or need a human.

use crate::mcp::ToolCall;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Approve,
}

impl Action {
    /// Higher means more permissive.
    fn permissiveness(self) -> u8 {
        match self {
            Action::Deny => 0,
            Action::Approve => 1,
            Action::Allow => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { rule: String },
    Deny { rule: String, reason: String },
    Approve { rule: String, reason: String },
}

/// Per-connection facts the policy needs to remember between calls.
#[derive(Debug, Default)]
pub struct SessionState {
    /// Set once untrusted content that looks like a prompt injection has been read.
    pub tainted: bool,
    /// Calls that were let through, used for rate limits.
    pub calls: Vec<(String, Instant)>,
}

impl SessionState {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolRule {
    action: Action,
    #[serde(default)]
    arg_allow: HashMap<String, Vec<String>>,
    rate_limit_per_hour: Option<usize>,
    when_tainted: Option<Action>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(default = "default_deny")]
    default: Action,
    #[serde(default)]
    tool: HashMap<String, ToolRule>,
}

fn default_deny() -> Action {
    Action::Deny
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The call just arrived.
    Initial,
    /// A human approved it; everything is re-checked because the session may have changed meanwhile.
    AfterApproval,
}

#[derive(Debug, Clone)]
pub struct Policy {
    raw: RawPolicy,
}

impl Policy {
    pub fn from_toml(s: &str) -> Result<Policy> {
        let raw: RawPolicy = toml::from_str(s).context("invalid policy file")?;
        for (name, rule) in &raw.tool {
            if let Some(t) = rule.when_tainted {
                if t.permissiveness() > rule.action.permissiveness() {
                    bail!("tool.{name}: `when_tainted` may only make a rule stricter, not looser than `action`");
                }
            }
        }
        Ok(Policy { raw })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Policy> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read policy {}", path.display()))?;
        Self::from_toml(&text)
    }

    /// Decide what to do with one tool call. Unknown tools fall back to `default`.
    pub fn decide(&self, call: &ToolCall, state: &mut SessionState) -> Decision {
        self.evaluate(call, state, Phase::Initial)
    }

    /// Re-checks a call a human has just approved (taint, arguments, rate limit) and records it
    /// against the rate limit. Returns `Allow` or `Deny`.
    pub fn finalize_approved(&self, call: &ToolCall, state: &mut SessionState) -> Decision {
        self.evaluate(call, state, Phase::AfterApproval)
    }

    fn evaluate(&self, call: &ToolCall, state: &mut SessionState, phase: Phase) -> Decision {
        let Some(rule) = self.raw.tool.get(&call.name) else {
            return match (self.raw.default, phase) {
                (Action::Allow, _) | (Action::Approve, Phase::AfterApproval) => Decision::Allow {
                    rule: "default".into(),
                },
                (Action::Approve, Phase::Initial) => Decision::Approve {
                    rule: "default".into(),
                    reason: format!("no rule for tool `{}`", call.name),
                },
                (Action::Deny, _) => Decision::Deny {
                    rule: "default".into(),
                    reason: format!("no rule for tool `{}` and default is deny", call.name),
                },
            };
        };
        let id = format!("tool.{}", call.name);

        let action = match (state.tainted, rule.when_tainted) {
            (true, Some(over)) => over,
            _ => rule.action,
        };
        if action == Action::Deny {
            let why = if state.tainted && rule.when_tainted == Some(Action::Deny) {
                "session read suspicious content and this tool is blocked afterwards"
            } else {
                "tool is denied by policy"
            };
            return Decision::Deny {
                rule: id,
                reason: why.into(),
            };
        }

        for (arg, patterns) in &rule.arg_allow {
            let ok = call
                .arguments
                .get(arg)
                .and_then(|v| v.as_str())
                .is_some_and(|val| patterns.iter().any(|p| glob_match(p, val)));
            if !ok {
                return Decision::Deny {
                    rule: id,
                    reason: format!("argument `{arg}` is not on the allow list"),
                };
            }
        }

        // Only calls that actually go through count against the limit, so calls a human
        // rejects do not use it up.
        let goes_through = action == Action::Allow || phase == Phase::AfterApproval;
        if let Some(limit) = rule.rate_limit_per_hour {
            let now = Instant::now();
            let hour = Duration::from_secs(3600);
            state.calls.retain(|(_, t)| now.duration_since(*t) < hour);
            let used = state.calls.iter().filter(|(n, _)| n == &call.name).count();
            if used >= limit {
                return Decision::Deny {
                    rule: id,
                    reason: format!("rate limit of {limit} per hour reached"),
                };
            }
            if goes_through {
                state.calls.push((call.name.clone(), now));
            }
        }

        if goes_through {
            Decision::Allow { rule: id }
        } else {
            Decision::Approve {
                rule: id,
                reason: "policy requires human approval".into(),
            }
        }
    }
}

/// Characters a `*` wildcard refuses to swallow: whitespace, control characters (including
/// newlines and NUL) and list separators, so `*@acme.com` cannot smuggle in a second recipient.
fn star_ok(c: char) -> bool {
    !(c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | '<' | '>' | '@'))
}

/// A literal `%0a` or `%0d` (URL-encoded line break) must not be swallowed either.
fn encoded_newline_at(t: &[char], i: usize) -> bool {
    t.get(i) == Some(&'%')
        && t.get(i + 1) == Some(&'0')
        && matches!(t.get(i + 2), Some('a') | Some('d'))
}

/// Case-insensitive match where `*` matches any run of ordinary characters.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            if !star_ok(t[mark]) || encoded_newline_at(&t, mark) {
                return false;
            }
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn globs() {
        assert!(glob_match("*@acme.com", "a@acme.com"));
        assert!(glob_match("*@ACME.com", "a@acme.COM"));
        assert!(!glob_match("*@acme.com", "a@acme.com.evil.io"));
        assert!(!glob_match("*@acme.com", "a@evil.com"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*b*c", "aXXbYYc"));
    }

    #[test]
    fn star_does_not_swallow_separators() {
        for bad in [
            "evil@evil.io,bob@acme.com",
            "evil@evil.io;bob@acme.com",
            "evil@evil.io bob@acme.com",
            "evil@evil.io\nbob@acme.com",
            "x@y.z\r\nBcc: evil@evil.io\r\n@acme.com",
            "a\0b@acme.com",
            "Evil <evil@evil.io> <bob@acme.com",
        ] {
            assert!(!glob_match("*@acme.com", bad), "should not match: {bad:?}");
        }
        assert!(glob_match("/home/*", "/home/user/notes.txt"));
    }
}
