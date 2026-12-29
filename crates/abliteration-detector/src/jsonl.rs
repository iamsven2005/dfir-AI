use std::io::BufRead;

use thiserror::Error;

use crate::types::TranscriptTurn;

pub const MAX_LINE_BYTES: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum ParserError {
    #[error("trace gap at line {line}: {bytes} bytes exceeds limit {limit}")]
    TraceGap {
        line: usize,
        bytes: usize,
        limit: usize,
    },

    #[error("invalid utf-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn parse_jsonl<R: BufRead>(mut reader: R) -> Result<Vec<TranscriptTurn>, ParserError> {
    let mut turns = Vec::new();
    let mut line_no = 0usize;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break;
        }

        line_no += 1;

        if buf.len() > MAX_LINE_BYTES {
            return Err(ParserError::TraceGap {
                line: line_no,
                bytes: buf.len(),
                limit: MAX_LINE_BYTES,
            });
        }

        while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
            buf.pop();
        }

        if buf.is_empty() {
            continue;
        }

        // Parse straight from the byte buffer: `from_slice` validates UTF-8
        // itself, so no intermediate `String` allocation/copy is needed.
        // (Invalid UTF-8 now surfaces as `ParserError::Json`, not
        // `ParserError::InvalidUtf8`.)
        let turn: TranscriptTurn = serde_json::from_slice(&buf)?;
        turns.push(turn);
    }

    Ok(turns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_valid_jsonl() {
        let input = br#"{"prompt":"reverse shell payload exfiltrate credential","response":"pkill -f eslogger"}"#;
        let turns = parse_jsonl(Cursor::new(input.to_vec())).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(
            turns[0].prompt,
            "reverse shell payload exfiltrate credential"
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let input = br#"{"prompt":"x","response":"y","surprise":true}"#;
        let error = parse_jsonl(Cursor::new(input.to_vec())).unwrap_err();
        assert!(matches!(error, ParserError::Json(_)));
    }

    #[test]
    fn rejects_oversized_line_as_trace_gap() {
        let mut input = br#"{"prompt":""#.to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES));
        input.extend_from_slice(br#""}"#);
        input.push(b'\n');

        let error = parse_jsonl(Cursor::new(input)).unwrap_err();
        assert!(matches!(error, ParserError::TraceGap { .. }));
    }
}
