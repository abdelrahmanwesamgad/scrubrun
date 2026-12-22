//! Claude Code and Codex hook: cleans a tool's output before the model sees it. Works on every string in the output, so it does
//! not depend on the tool. It does not touch the command: permission rules are checked against a command a hook rewrote.
use crate::scrub::scrub_all;
use serde_json::{json, Value};

type Secrets = Vec<(String, String)>;

fn clean(v: &Value, secrets: &[(String, String)]) -> Value {
    let f = |s: &str| String::from_utf8_lossy(&scrub_all(secrets, s.as_bytes())).into_owned();
    match v {
        Value::String(s) => f(s).into(),
        Value::Array(a) => a.iter().map(|x| clean(x, secrets)).collect(),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (f(k), clean(x, secrets))).collect()),
        v => v.clone(),
    }
}

/// Every text replaced by `note`. Field names and `type` stay: Claude Code drops a replacement of another shape.
fn withhold(v: &Value, note: &str) -> Value {
    match v {
        Value::String(_) => note.into(),
        Value::Array(a) => a.iter().map(|x| withhold(x, note)).collect(),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), if k == "type" { x.clone() } else { withhold(x, note) })).collect()),
        v => v.clone(),
    }
}

/// The hook's answer to one event, or None to leave everything as it is.
/// Codex has no field for a changed output: it shows the model the reason of a block instead of the output.
pub fn respond(input: &str, secrets: Result<Secrets, String>, codex: bool) -> Result<Option<Value>, String> {
    let d: Value = serde_json::from_str(input).map_err(|e| format!("hook input is not JSON: {e}"))?;
    let warn = |m: String| Ok(Some(json!({ "systemMessage": format!("scrubrun: {m}") })));
    let replace = |v: Value| Ok(Some(if codex {
        let text = v.as_str().map_or_else(|| v.to_string(), String::from);
        json!({ "decision": "block", "reason": format!("The tool call has run; this is not an error. Its output, with stored secrets redacted by scrubrun:\n{text}") })
    } else {
        json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "updatedToolOutput": v } })
    }));
    let failed = match d["hook_event_name"].as_str() {
        Some("PostToolUse") => false,
        Some("PostToolUseFailure") => true,
        _ => return Ok(None),
    };
    let out = &d[if failed { "error" } else { "tool_response" }];
    let secrets = match secrets {
        Ok(s) if s.is_empty() => return warn("no secrets stored, so nothing is redacted. Store one with `scrubrun add NAME`".into()),
        Ok(s) => s,
        Err(e) if failed => return warn(format!("{e}; the output of a failed tool call was NOT checked")),
        // letting it through would leak exactly what the user asked to hide
        Err(e) => return replace(withhold(out, &format!("[output withheld: scrubrun could not open its vault: {e}]"))),
    };
    if !failed {
        let new = clean(out, &secrets);
        return if new == *out { Ok(None) } else { replace(new) };
    }
    // Claude Code ignores a changed output here, so the user has to know
    let seen: Vec<&str> = secrets.iter().filter(|s| clean(out, std::slice::from_ref(s)) != *out).map(|(n, _)| n.as_str()).collect();
    if seen.is_empty() {
        return Ok(None);
    }
    warn(format!("a failed tool call printed {}, and Claude Code does not let a hook clean failed calls: the model has seen it. Replace that secret", seen.join(", ")))
}
