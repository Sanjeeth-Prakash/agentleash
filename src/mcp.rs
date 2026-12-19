//! Helpers for the small part of MCP (JSON-RPC 2.0 over stdio) that agentleash cares about.

use serde_json::{json, Value};

/// A `tools/call` request seen on its way from the agent to the tool server.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: Value,
    pub name: String,
    pub arguments: Value,
}

/// Returns `Some` only for a JSON-RPC request with method `tools/call` and an `id`.
pub fn parse_tool_call(line: &str) -> Option<ToolCall> {
    let v: Value = serde_json::from_str(line).ok()?;
    if v.get("method")?.as_str()? != "tools/call" {
        return None;
    }
    let id = v.get("id")?.clone();
    let params = v.get("params")?;
    let name = params.get("name")?.as_str()?.to_string();
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Some(ToolCall {
        id,
        name,
        arguments,
    })
}

/// A tool-level error result for `id`, readable by the agent. One JSON line, no trailing newline.
pub fn blocked_response(id: &Value, reason: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": format!("Blocked by agentleash: {reason}") }]
        }
    })
    .to_string()
}

/// A JSON-RPC protocol error for `id` (used when the tool server dies).
pub fn error_response(id: &Value, message: &str) -> String {
    error_with_code(id, -32000, message)
}

/// A JSON-RPC protocol error with an explicit code (-32700 parse error, -32600 invalid request).
pub fn error_with_code(id: &Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
    .to_string()
}

/// True if the message names a `tools/call` method in any spelling (case, whitespace). Used to refuse
/// lookalikes that [`parse_tool_call`] rejects but a lenient server might still run.
pub fn looks_like_tools_call(v: &Value) -> bool {
    v.get("method")
        .and_then(|m| m.as_str())
        .is_some_and(|m| m.to_lowercase().contains("tools/call"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tool_call() {
        let line = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"a@b.c"}}}"#;
        let c = parse_tool_call(line).unwrap();
        assert_eq!(c.id, json!(7));
        assert_eq!(c.name, "send_email");
        assert_eq!(c.arguments["to"], "a@b.c");
    }

    #[test]
    fn ignores_other_messages_and_garbage() {
        assert!(parse_tool_call(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#).is_none());
        assert!(parse_tool_call(
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}"#
        )
        .is_none());
        assert!(parse_tool_call("not json").is_none());
    }

    #[test]
    fn blocked_response_is_tool_error() {
        let v: Value = serde_json::from_str(&blocked_response(&json!(3), "nope")).unwrap();
        assert_eq!(v["id"], 3);
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(
            v["result"]["content"][0]["text"],
            "Blocked by agentleash: nope"
        );
    }
}
