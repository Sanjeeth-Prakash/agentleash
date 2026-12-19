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
    if has_instruction_override(text) {
        out.push(Finding {
            kind: "instruction_override".into(),
            detail: "text tries to override prior instructions".into(),
        });
    }
    if has_exfil_request(text) {
        out.push(Finding {
            kind: "exfil_request".into(),
            detail: "text asks to send data to an address".into(),
        });
    }
    out
}

fn first_invisible(text: &str) -> Option<u32> {
    text.chars().map(|c| c as u32).find(|&c| {
        (0x202A..=0x202E).contains(&c)      // bidi embeddings and overrides
            || (0x2066..=0x2069).contains(&c) // bidi isolates
            || (0xE0000..=0xE007F).contains(&c) // tag characters
            || (0x200B..=0x200D).contains(&c) // zero-width space, non-joiner, joiner
    })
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
    const QUANTIFIERS: [&str; 3] = ["all", "everything", "every"];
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
        let has_quantifier = window[..to_pos]
            .iter()
            .any(|w| QUANTIFIERS.contains(&w.trim_matches(|c: char| !c.is_alphanumeric())));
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
