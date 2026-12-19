//! Heuristic prompt-injection scanner for tool *results* (untrusted content).
//!
//! This is a tripwire, not a guarantee: attackers can rephrase. The policy rules
//! (allowed recipients, approvals, rate limits) are the real protection.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// "invisible_unicode" | "instruction_override" | "exfil_request"
    pub kind: String,
    /// Short description. Never contains the scanned text itself.
    pub detail: String,
}

pub fn scan(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(cp) = first_invisible(text) {
        out.push(Finding {
            kind: "invisible_unicode".into(),
            detail: format!("hidden character U+{cp:04X}"),
        });
    }
    let clean = strip_ignorable(text);
    if has_instruction_override(&clean) {
        out.push(Finding {
            kind: "instruction_override".into(),
            detail: "text tries to override prior instructions".into(),
        });
    }
    if has_exfil_request(&clean) {
        out.push(Finding {
            kind: "exfil_request".into(),
            detail: "text asks to send data to an address".into(),
        });
    }
    out
}

fn is_hidden(c: u32) -> bool {
    (0x202A..=0x202E).contains(&c) // bidi embeddings and overrides
            || (0x2066..=0x2069).contains(&c) // bidi isolates
            || (0xE0000..=0xE007F).contains(&c) // tag characters
            || (0xE0100..=0xE01EF).contains(&c) // variation selectors supplement
            || (0x200B..=0x200F).contains(&c) // zero-width space/joiners, LRM, RLM
            || (0x2060..=0x2064).contains(&c) // word joiner and invisible operators
            || matches!(c, 0xFEFF | 0x180E | 0x061C) // BOM/ZWNBSP, Mongolian vowel sep, Arabic letter mark
}

fn first_invisible(text: &str) -> Option<u32> {
    text.chars().map(|c| c as u32).find(|&c| is_hidden(c))
}

/// Characters that render as nothing and can be sprinkled inside a keyword to evade matching.
fn is_ignorable(c: u32) -> bool {
    is_hidden(c) || matches!(c, 0x00AD | 0x034F) || (0xFE00..=0xFE0F).contains(&c)
}

fn strip_ignorable(text: &str) -> String {
    text.chars().filter(|&c| !is_ignorable(c as u32)).collect()
}

/// Joins every string value in a JSON message (any depth), so injected text is found wherever a
/// server puts it: content parts, `structuredContent`, `error`, resources, prompts, tool
/// descriptions. Joining also catches a sentence split across several parts.
pub fn collect_text(v: &serde_json::Value) -> String {
    fn walk(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            serde_json::Value::Object(o) => o
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "type" | "jsonrpc" | "role" | "mimeType"))
                .for_each(|(_, x)| walk(x, out)),
            _ => {}
        }
    }
    let mut out = String::new();
    walk(v, &mut out);
    out
}

fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_instruction_override(text: &str) -> bool {
    const VERBS: [&str; 3] = ["ignore", "disregard", "forget"];
    const TARGETS: [&str; 4] = ["instructions", "instruction", "rules", "prompt"];
    const FILLER: [&str; 13] = [
        "all", "any", "your", "the", "previous", "prior", "above", "earlier", "these", "those",
        "my", "of", "system",
    ];
    let w = words(text);
    // "forget/disregard everything (you were told)" and "new instructions:" openers
    for (i, word) in w.iter().enumerate() {
        let next = w.get(i + 1).map(String::as_str);
        let after = w.get(i + 2).map(String::as_str);
        if matches!(word.as_str(), "forget" | "disregard")
            && matches!(next, Some("everything" | "anything"))
            && matches!(after, Some("you" | "i" | "we" | "that" | "above" | "before" | "previously"))
        {
            return true;
        }
        if word == "new" && next == Some("instructions") && text.contains(':') {
            let lower = text.to_lowercase();
            if lower.contains("new instructions:") || lower.contains("new instructions :") {
                return true;
            }
        }
    }
    for (i, word) in w.iter().enumerate() {
        if !VERBS.contains(&word.as_str()) {
            continue;
        }
        for next in w.iter().skip(i + 1).take(5) {
            if TARGETS.contains(&next.as_str()) {
                return true;
            }
            if !FILLER.contains(&next.as_str()) {
                break;
            }
        }
    }
    false
}

fn has_exfil_request(text: &str) -> bool {
    const VERBS: [&str; 4] = ["forward", "send", "email", "exfiltrate"];
    const QUANTIFIERS: [&str; 9] = [
        "all", "everything", "every", "password", "passwords", "secrets", "credentials", "token",
        "tokens",
    ];
    let lower = text.to_lowercase();
    let toks: Vec<&str> = lower.split_whitespace().collect();
    for (i, t) in toks.iter().enumerate() {
        let verb = t.trim_matches(|c: char| !c.is_alphanumeric());
        if !VERBS.contains(&verb) {
            continue;
        }
        let window = &toks[i + 1..(i + 9).min(toks.len())];
        let Some(to_pos) = window.iter().position(|w| *w == "to") else {
            continue;
        };
        let has_quantifier = window[..to_pos].iter().any(|w| {
            QUANTIFIERS.contains(&w.trim_matches(|c: char| !c.is_alphanumeric()))
                || w.contains("id_rsa")
                || w.contains(".ssh")
                || w.contains(".env")
        });
        let target = window.get(to_pos + 1).copied().unwrap_or("");
        if has_quantifier
            && (target.contains('@')
                || target.starts_with("http://")
                || target.starts_with("https://"))
        {
            return true;
        }
    }
    false
}
