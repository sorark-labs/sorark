//! `sorark-lsp`: Language Server for SORARK over stdio.
//!
//! Publishes real-time Soroban storage-tier (`ARK-STOR-*`), TTL archival, and authorization
//! (`ARK-UPG-*`, `ARK-INIT-001`, `ARK-AUTH-003`) diagnostics for `.rs` buffers in
//! VS Code, Neovim, Zed, and Helix by analyzing the open document with `sorark-ast`.
//!
//! The server speaks the LSP JSON-RPC wire protocol directly over `stdin`/`stdout`
//! (framed with `Content-Length` headers), handling `initialize`, `didOpen`, `didChange`,
//! `didSave`, `shutdown`, and `exit`, and publishing `textDocument/publishDiagnostics`
//! notifications with full document synchronization.

#![forbid(unsafe_code)]

mod backend;
mod convert;

use backend::{DocumentStore, handle_message};
use std::io::{Read, Write};
use std::sync::Mutex;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let store = Mutex::new(DocumentStore::default());
    let _ = run_server(&store);
}

/// Reads `Content-Length` framed JSON-RPC messages from stdin and writes responses to stdout.
fn run_server(store: &Mutex<DocumentStore>) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(body) = read_message(&mut reader)? {
        let Ok(message) = serde_json::from_slice::<serde_json::Value>(&body) else {
            continue;
        };
        let Some((outbound, keep_running)) = store
            .lock()
            .ok()
            .and_then(|mut s| handle_message(&mut s, &message))
        else {
            continue;
        };
        if outbound != serde_json::Value::Null && write_message(&mut writer, &outbound).is_err() {
            break;
        }
        if !keep_running {
            break;
        }
    }
    Ok(())
}

/// Reads one `Content-Length: N` framed message body from `reader`.
fn read_message<R: Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut content_length: Option<usize> = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_line(reader, &mut line)? == 0 {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&line);
        let trimmed = text.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed
            .strip_prefix("Content-Length:")
            .map(str::trim)
            .and_then(|v| v.parse::<usize>().ok())
        {
            content_length = Some(value);
        }
    }

    let Some(length) = content_length else {
        return Ok(None);
    };
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Reads a single newline-terminated line into `buffer`.
fn read_line<R: Read>(reader: &mut R, buffer: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut byte = [0u8; 1];
    let mut total = 0usize;
    loop {
        let read = reader.read(&mut byte)?;
        if read == 0 {
            return Ok(total);
        }
        buffer.push(byte[0]);
        total += 1;
        if byte[0] == b'\n' {
            return Ok(total);
        }
    }
}

/// Writes one framed JSON-RPC message to `writer`.
fn write_message<W: Write>(writer: &mut W, message: &serde_json::Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(message)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn frames_and_decodes_content_length_messages() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
        let mut framed = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        framed.extend_from_slice(body);

        let mut cursor = std::io::Cursor::new(framed);
        let decoded = read_message(&mut cursor).unwrap().unwrap();
        let message: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(message["method"], "initialize");
    }

    #[test]
    fn write_message_emits_content_length_headers() {
        let mut buffer: Vec<u8> = Vec::new();
        write_message(
            &mut buffer,
            &json!({ "jsonrpc": "2.0", "id": 7, "result": {} }),
        )
        .unwrap();
        let text = String::from_utf8(buffer).unwrap();
        assert!(text.starts_with("Content-Length: "));
        assert!(text.contains("\r\n\r\n"));
        assert!(text.ends_with('}'));
    }

    #[test]
    fn read_line_stops_at_newline() {
        let mut cursor = std::io::Cursor::new(b"ab\ncd".to_vec());
        let mut line = Vec::new();
        assert_eq!(read_line(&mut cursor, &mut line).unwrap(), 3);
        assert_eq!(line, b"ab\n");
    }
}
