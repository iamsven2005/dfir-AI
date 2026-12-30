//! Bounded line reader for JSONL transcripts.
//!
//! Port of `.reference/internal/parsers/linereader/linereader.go`.
//!
//! A single giant line (accidental or adversarial) must never blind a
//! forensic parser to the evidence that follows it: an over-long line is
//! reported with [`Line::overflow`] set and reading resumes at the next
//! line instead of aborting the whole stream.

use std::io::{self, BufRead, BufReader, Read};

/// One logical line from a [`Reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Line content without the trailing newline. Empty when `overflow`.
    pub bytes: Vec<u8>,
    /// Byte offset of the line start in the underlying stream.
    pub offset: i64,
    /// 1-based line number.
    pub number: usize,
    /// True when the line exceeded the bound and was skipped.
    pub overflow: bool,
    /// Number of bytes skipped when `overflow` is true.
    pub over_bytes: i64,
}

impl Line {
    /// The line as UTF-8 (lossy), without the trailing newline.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

/// Yields bounded lines from a reader.
pub struct Reader<R: Read> {
    inner: BufReader<R>,
    max_line: usize,
    offset: i64,
    line_no: usize,
}

impl<R: Read> Reader<R> {
    /// Create a reader bounding each line to `max_line` bytes.
    pub fn new(r: R, max_line: usize) -> Self {
        Self {
            inner: BufReader::with_capacity(64 * 1024, r),
            max_line,
            offset: 0,
            line_no: 0,
        }
    }

    /// Next line, or `Ok(None)` at end of input.
    ///
    /// An over-long line returns a [`Line`] with `overflow` set and
    /// `over_bytes` counting every byte consumed for it (including the
    /// newline, when present); the following line parses normally.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        let start = self.offset;
        let mut buf: Vec<u8> = Vec::new();
        let mut overflow = false;
        let mut over: i64 = 0;
        loop {
            let mut chunk: Vec<u8> = Vec::new();
            match self.inner.read_until(b'\n', &mut chunk) {
                Ok(0) => {
                    // EOF with nothing read.
                    if buf.is_empty() && !overflow && over == 0 {
                        return Ok(None);
                    }
                    self.line_no += 1;
                    return Ok(Some(finish(buf, start, self.line_no, overflow, over)));
                }
                Ok(n) => {
                    self.offset += n as i64;
                    if !overflow {
                        if buf.len() + chunk.len() > self.max_line {
                            overflow = true;
                            over = (buf.len() + chunk.len()) as i64;
                            buf.clear();
                        } else {
                            buf.append(&mut chunk);
                        }
                    } else {
                        over += chunk.len() as i64;
                    }
                    // read_until returns a short chunk only at EOF or when
                    // it hit the newline; a full buffer without a newline
                    // is signalled by the last byte not being '\n' and the
                    // buffer being full. Distinguish by checking whether
                    // the chunk ended in a newline.
                    if chunk.last() == Some(&b'\n') {
                        self.line_no += 1;
                        return Ok(Some(finish(buf, start, self.line_no, overflow, over)));
                    }
                    // No newline yet: either EOF (handled by Ok(0) on the
                    // next call only if nothing remains) or buffer-full.
                    // Peek: if the underlying reader is at EOF, the next
                    // read_until returns 0 and we finish above. To avoid
                    // losing a final unterminated line, check EOF by
                    // attempting a read only when the chunk filled the
                    // buffer; read_until already consumed through EOF if
                    // there was no newline, so a short chunk means EOF.
                    if chunk.len() < self.inner.capacity() {
                        // Short chunk without newline => EOF reached.
                        self.line_no += 1;
                        return Ok(Some(finish(buf, start, self.line_no, overflow, over)));
                    }
                    // Buffer full, no newline: keep consuming.
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn finish(buf: Vec<u8>, start: i64, n: usize, overflow: bool, over: i64) -> Line {
    if overflow {
        return Line {
            bytes: Vec::new(),
            offset: start,
            number: n,
            overflow: true,
            over_bytes: over,
        };
    }
    let mut buf = buf;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    Line {
        bytes: buf,
        offset: start,
        number: n,
        overflow: false,
        over_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(input: &[u8], max: usize) -> Reader<std::io::Cursor<Vec<u8>>> {
        Reader::new(std::io::Cursor::new(input.to_vec()), max)
    }

    #[test]
    fn reads_lines_with_offsets_and_numbers() {
        let mut r = reader(b"one\ntwo\nthree", 1024);
        let l = r.next_line().unwrap().unwrap();
        assert_eq!(l.bytes, b"one");
        assert_eq!((l.offset, l.number, l.overflow), (0, 1, false));
        let l = r.next_line().unwrap().unwrap();
        assert_eq!(l.bytes, b"two");
        assert_eq!((l.offset, l.number), (4, 2));
        let l = r.next_line().unwrap().unwrap();
        assert_eq!(l.bytes, b"three");
        assert_eq!((l.offset, l.number), (8, 3));
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn empty_input_is_immediately_eof() {
        let mut r = reader(b"", 1024);
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn empty_lines_are_returned_not_skipped() {
        let mut r = reader(b"\n\nx\n", 1024);
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"");
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"");
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"x");
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn overlong_line_is_skipped_and_reading_resumes() {
        let mut input = b"short\n".to_vec();
        input.extend(std::iter::repeat_n(b'x', 20));
        input.extend_from_slice(b"\nafter\n");
        let mut r = reader(&input, 10);
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"short");
        let l = r.next_line().unwrap().unwrap();
        assert!(l.overflow);
        assert_eq!(l.number, 2);
        assert_eq!(l.offset, 6);
        assert_eq!(l.over_bytes, 21); // 20 x's + newline
        assert!(l.bytes.is_empty());
        let l = r.next_line().unwrap().unwrap();
        assert_eq!(l.bytes, b"after");
        assert_eq!(l.number, 3);
    }

    #[test]
    fn overlong_line_at_eof_without_newline() {
        let mut r = reader(b"ok\n0123456789ABCDEF", 10);
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"ok");
        let l = r.next_line().unwrap().unwrap();
        assert!(l.overflow);
        assert_eq!(l.over_bytes, 16);
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn line_exactly_at_bound_is_not_overflow() {
        // The bound counts raw bytes including the newline, as in Go:
        // 10 chars + '\n' == 11 bytes fits a bound of 11, not of 10.
        let mut r = reader(b"0123456789\nnext\n", 11);
        let l = r.next_line().unwrap().unwrap();
        assert!(!l.overflow);
        assert_eq!(l.bytes, b"0123456789");
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"next");
    }

    #[test]
    fn crlf_newline_is_trimmed() {
        let mut r = reader(b"a\r\nb\r\n", 1024);
        // Go trims only the trailing '\n' here; plaso trims "\r\n" itself.
        // The reader keeps '\r' as part of the line, matching Go.
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"a\r");
        assert_eq!(r.next_line().unwrap().unwrap().bytes, b"b\r");
    }
}
