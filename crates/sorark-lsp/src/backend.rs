//! LSP backend: document lifecycle handling, SORARK analysis, and JSON-RPC dispatch.

use crate::convert::{
    LspDiagnostic, quick_fix_to_code_action, rule_descriptor_to_hover, to_lsp_diagnostics,
};
use serde_json::{Value, json};
use sorark_ast::{parse_single_source, run_rules_on_context};
use sorark_ir::{Diagnostic, SorarkConfig, find_rule_descriptor, quick_fixes_for};
use std::collections::HashMap;

/// In-memory open-document store keyed by LSP document URI.
#[derive(Default)]
pub struct DocumentStore {
    documents: HashMap<String, String>,
}

impl DocumentStore {
    /// Stores the full document text for `uri`.
    pub fn set(&mut self, uri: &str, text: String) {
        self.documents.insert(uri.to_string(), text);
    }

    /// Returns the stored document text for `uri`, if opened.
    #[must_use]
    pub fn get(&self, uri: &str) -> Option<&String> {
        self.documents.get(uri)
    }

    /// Applies a full `contentChanges` list (last full-document text wins).
    pub fn apply_changes(&mut self, uri: &str, changes: &[Value]) {
        if let Some(last) = changes.last() {
            if let Some(text) = last.get("text").and_then(Value::as_str) {
                self.set(uri, text.to_string());
            }
        }
    }
}

/// Runs the SORARK AST rules over one Rust buffer and returns raw SORARK diagnostics.
#[must_use]
pub fn analyze_rust_diagnostics(source: &str, file_label: &str) -> Vec<Diagnostic> {
    match parse_single_source("sorark_lsp", file_label, source) {
        Ok(ctx) => run_rules_on_context(&ctx, &SorarkConfig::default()),
        Err(_) => Vec::new(),
    }
}

/// Runs the SORARK AST rules over one Rust buffer and converts findings to LSP diagnostics.
#[must_use]
pub fn analyze_rust_source(source: &str, file_label: &str) -> Vec<LspDiagnostic> {
    to_lsp_diagnostics(&analyze_rust_diagnostics(source, file_label))
}

/// Builds the `initialize` response advertising full text-document sync, code actions, and hover.
#[must_use]
pub fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": 1,
            "codeActionProvider": true,
            "hoverProvider": true,
            "documentSelector": [{ "language": "rust", "scheme": "file" }]
        },
        "serverInfo": {
            "name": "sorark-lsp",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

/// Builds one `textDocument/publishDiagnostics` notification payload.
#[must_use]
pub fn publish_diagnostics_params(uri: &str, diagnostics: &[LspDiagnostic]) -> Value {
    json!({ "uri": uri, "diagnostics": diagnostics })
}

/// Handles one decoded JSON-RPC message, returning the message to emit (if any).
///
/// Returns `None` when the server must keep running silently; returns
/// `Some((message, continue_running))` where `continue_running` is `false` only
/// after an `exit` notification.
pub fn handle_message(store: &mut DocumentStore, message: &Value) -> Option<(Value, bool)> {
    let method = message.get("method").and_then(Value::as_str)?;
    let id = message.get("id").cloned();

    match method {
        "initialize" => {
            let result = initialize_result();
            Some((respond(id, &result), true))
        }
        "shutdown" => Some((respond(id, &Value::Null), true)),
        "exit" => Some((Value::Null, false)),
        "textDocument/didOpen" => {
            let uri = document_uri(message, &["textDocument", "uri"])?;
            let text = pointer(message, &["textDocument", "text"])
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(text) = text {
                store.set(&uri, text);
            }
            Some((publish_for(store, &uri), true))
        }
        "textDocument/didChange" => {
            let uri = document_uri(message, &["textDocument", "uri"])?;
            let changes: Vec<Value> = pointer(message, &["contentChanges"])
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            store.apply_changes(&uri, &changes);
            Some((publish_for(store, &uri), true))
        }
        "textDocument/didSave" => {
            let uri = document_uri(message, &["textDocument", "uri"])?;
            if let Some(text) = message.get("text").and_then(Value::as_str) {
                store.set(&uri, text.to_string());
            }
            Some((publish_for(store, &uri), true))
        }
        "textDocument/codeAction" => {
            let uri = document_uri(message, &["textDocument", "uri"])?;
            let start_line = pointer(message, &["range", "start", "line"])
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let end_line = pointer(message, &["range", "end", "line"])
                .and_then(Value::as_u64)
                .unwrap_or(start_line as u64) as usize;
            let actions = code_actions_for_range(store, &uri, start_line, end_line);
            Some((respond(id, &Value::Array(actions)), true))
        }
        "textDocument/hover" => {
            let uri = document_uri(message, &["textDocument", "uri"])?;
            let line = pointer(message, &["position", "line"])
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let hover = hover_for_line(store, &uri, line).unwrap_or(Value::Null);
            Some((respond(id, &hover), true))
        }
        _ => None,
    }
}

/// Computes LSP `CodeAction` items for diagnostics intersecting 0-based `[start_line, end_line]`.
fn code_actions_for_range(
    store: &DocumentStore,
    uri: &str,
    start_line: usize,
    end_line: usize,
) -> Vec<Value> {
    let Some(text) = store.get(uri) else {
        return Vec::new();
    };
    analyze_rust_diagnostics(text, uri)
        .iter()
        .filter(|diag| {
            diag.span.as_ref().is_some_and(|span| {
                let zero_line = span.line.saturating_sub(1);
                zero_line >= start_line && zero_line <= end_line
            })
        })
        .flat_map(quick_fixes_for)
        .map(|fix| quick_fix_to_code_action(uri, &fix))
        .collect()
}

/// Computes an LSP `Hover` payload for the first diagnostic on 0-based `line`, if any.
fn hover_for_line(store: &DocumentStore, uri: &str, line: usize) -> Option<Value> {
    let text = store.get(uri)?;
    let diag = analyze_rust_diagnostics(text, uri).into_iter().find(|d| {
        d.span
            .as_ref()
            .is_some_and(|span| span.line.saturating_sub(1) == line)
    })?;
    let descriptor = find_rule_descriptor(&diag.rule_id)?;
    Some(rule_descriptor_to_hover(&descriptor))
}

/// Publishes diagnostics for `uri` from its stored text (empty array clears prior findings).
fn publish_for(store: &DocumentStore, uri: &str) -> Value {
    let diagnostics = store
        .get(uri)
        .map(|text| analyze_rust_source(text, uri))
        .unwrap_or_default();
    let params = publish_diagnostics_params(uri, &diagnostics);
    json!({ "jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": params })
}

/// Reads a nested JSON pointer of keys (e.g. `["textDocument", "uri"]`).
fn pointer<'a>(message: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cursor = message.get("params")?;
    for key in path {
        cursor = cursor.get(key)?;
    }
    Some(cursor)
}

/// Extracts the document URI from a notification's `params.textDocument.uri`.
fn document_uri(message: &Value, path: &[&str]) -> Option<String> {
    pointer(message, path)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Wraps a result payload into a JSON-RPC response for `id`.
fn respond(id: Option<Value>, result: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": result })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNSAFE_SOURCE: &str = r#"
        use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

        #[contracttype]
        pub enum DataKey { Admin }

        #[contract]
        pub struct Vault;

        #[contractimpl]
        impl Vault {
            pub fn initialize(env: Env, admin: Address) {
                env.storage().instance().set(&DataKey::Admin, &admin);
            }
        }
    "#;

    #[test]
    fn analyze_publishes_rule_codes_for_rust_buffers() {
        let diags = analyze_rust_source(UNSAFE_SOURCE, "file:///src/lib.rs");
        assert!(
            diags.iter().any(|d| d.code == "ARK-INIT-001"),
            "Expected ARK-INIT-001 diagnostics, got: {diags:#?}"
        );
        assert!(diags.iter().all(|d| d.source == "sorark"));
    }

    #[test]
    fn analyze_returns_empty_for_clean_buffers_and_invalid_sources() {
        assert!(analyze_rust_source("fn ok() {}", "file:///ok.rs").is_empty());
        assert!(analyze_rust_source("not rust {{{", "file:///bad.rs").is_empty());
    }

    #[test]
    fn initialize_advertises_full_document_sync() {
        let result = initialize_result();
        assert_eq!(result["capabilities"]["textDocumentSync"], 1);
        assert_eq!(result["serverInfo"]["name"], "sorark-lsp");
    }

    #[test]
    fn handle_message_publishes_diagnostics_on_open_change_and_save() {
        let open = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": { "uri": "file:///src/lib.rs", "text": UNSAFE_SOURCE }
            }
        });
        let mut store = DocumentStore::default();
        let (message, keep_running) = handle_message(&mut store, &open).unwrap();
        assert!(keep_running);
        assert_eq!(message["method"], "textDocument/publishDiagnostics");
        assert_eq!(message["params"]["uri"], "file:///src/lib.rs");
        assert!(
            message["params"]["diagnostics"]
                .as_array()
                .is_some_and(|d| !d.is_empty())
        );

        let change = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": "file:///src/lib.rs" },
                "contentChanges": [ { "text": "fn clean() {}" } ]
            }
        });
        let (message, _) = handle_message(&mut store, &change).unwrap();
        assert_eq!(
            message["params"]["diagnostics"].as_array().unwrap().len(),
            0
        );

        let save = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": "file:///src/lib.rs" } }
        });
        let (_, keep_running) = handle_message(&mut store, &save).unwrap();
        assert!(keep_running);
    }

    #[test]
    fn handle_message_answers_initialize_and_stops_on_exit() {
        let mut store = DocumentStore::default();
        let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let (response, keep_running) = handle_message(&mut store, &init).unwrap();
        assert!(keep_running);
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["capabilities"]["textDocumentSync"], 1);

        let exit = json!({ "jsonrpc": "2.0", "method": "exit" });
        let (_, keep_running) = handle_message(&mut store, &exit).unwrap();
        assert!(!keep_running);
    }

    #[test]
    fn handle_message_serves_code_actions_and_hover_for_diagnostics() {
        let mut store = DocumentStore::default();
        store.set("file:///src/lib.rs", UNSAFE_SOURCE.to_string());

        // Line 12 (0-based 11) is `env.storage().instance().set(&DataKey::Admin, &admin);`
        let diags = analyze_rust_diagnostics(UNSAFE_SOURCE, "file:///src/lib.rs");
        let stor_diag = diags
            .iter()
            .find(|d| d.rule_id == "ARK-STOR-002")
            .expect("expected ARK-STOR-002");
        let zero_line = stor_diag.span.as_ref().unwrap().line - 1;

        let action_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": "file:///src/lib.rs" },
                "range": {
                    "start": { "line": zero_line, "character": 0 },
                    "end": { "line": zero_line, "character": 0 }
                }
            }
        });
        let (action_resp, keep_running) = handle_message(&mut store, &action_req).unwrap();
        assert!(keep_running);
        let actions = action_resp["result"].as_array().unwrap();
        assert!(
            actions
                .iter()
                .any(|a| a["title"].as_str().unwrap_or("").contains("extend_ttl")),
            "expected extend_ttl quick fix, got: {actions:#?}"
        );
        assert!(
            actions
                .iter()
                .any(|a| a["title"].as_str().unwrap_or("").contains("sorark-ignore")),
            "expected sorark-ignore quick fix, got: {actions:#?}"
        );

        let hover_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": "file:///src/lib.rs" },
                "position": { "line": zero_line, "character": 4 }
            }
        });
        let (hover_resp, _) = handle_message(&mut store, &hover_req).unwrap();
        let hover_md = hover_resp["result"]["contents"]["value"].as_str().unwrap();
        assert!(
            hover_md.contains("ARK-"),
            "expected rule docs, got: {hover_md}"
        );
        assert!(hover_md.contains("Remediation:"));
    }
}
