use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServeError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn render_package_html(pkg: &Path) -> Result<String, ServeError> {
    let mut rows = String::new();
    let manifest = pkg.join("manifest.jsonl");
    if manifest.exists() {
        for line in std::fs::read_to_string(&manifest)?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(line)?;
            let sha = value.get("sha256").and_then(|v| v.as_str()).unwrap_or("?");
            let source = value.get("source").and_then(|v| v.as_str()).unwrap_or("?");
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                html_escape(sha),
                html_escape(source)
            ));
        }
    }

    Ok(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>AgentDFIR</title></head>\
         <body><h1>AgentDFIR package</h1><p>{}</p>\
         <table><thead><tr><th>SHA-256</th><th>Source</th></tr></thead><tbody>{}</tbody></table></body></html>",
        html_escape(&pkg.display().to_string()),
        rows,
    ))
}

pub fn serve(pkg: &Path, addr: &str) -> Result<(), ServeError> {
    let listener = TcpListener::bind(addr)?;
    let html = render_package_html(pkg)?;

    for stream in listener.incoming() {
        let mut stream = stream?;
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        stream.write_all(response.as_bytes())?;
    }

    Ok(())
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_empty_package_html() {
        let dir = std::env::temp_dir().join(format!("agentdfir-serve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let html = render_package_html(&dir).unwrap();
        assert!(html.contains("AgentDFIR package"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
