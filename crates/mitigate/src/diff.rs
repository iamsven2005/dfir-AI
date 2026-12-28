//! Minimal unified diff (Myers, 3 lines of context).

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Del,
    Add,
}

fn split_lines(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    let s = s.strip_suffix('\n').unwrap_or(s);
    s.split('\n').map(str::to_string).collect()
}

fn myers(a: &[String], b: &[String]) -> Vec<Op> {
    let n = a.len();
    let m = b.len();
    let max = n + m;
    if max == 0 {
        return Vec::new();
    }
    let off = max as i32;
    let mut v = vec![0i32; 2 * max + 2];
    let mut trace: Vec<Vec<i32>> = Vec::new();
    for d in 0..=max {
        trace.push(v.clone());
        let mut k = -(d as i32);
        while k <= d as i32 {
            let mut x = if k == -(d as i32)
                || (k != d as i32 && v[(off + k - 1) as usize] < v[(off + k + 1) as usize])
            {
                v[(off + k + 1) as usize]
            } else {
                v[(off + k - 1) as usize] + 1
            };
            let mut y = x - k;
            while (x as usize) < n && (y as usize) < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[(off + k) as usize] = x;
            if x as usize >= n && y as usize >= m {
                return backtrack(&trace, a, b, off, d);
            }
            k += 2;
        }
    }
    Vec::new()
}

fn backtrack(trace: &[Vec<i32>], a: &[String], b: &[String], off: i32, mut d: usize) -> Vec<Op> {
    let mut x = a.len() as i32;
    let mut y = b.len() as i32;
    let mut ops = Vec::new();
    while d > 0 {
        let v = &trace[d];
        let k = x - y;
        let pk = if k == -(d as i32)
            || (k != d as i32 && v[(off + k - 1) as usize] < v[(off + k + 1) as usize])
        {
            k + 1
        } else {
            k - 1
        };
        let px = v[(off + pk) as usize];
        let py = px - pk;
        while x > px && y > py {
            ops.push(Op::Eq);
            x -= 1;
            y -= 1;
        }
        if x == px {
            ops.push(Op::Add);
        } else {
            ops.push(Op::Del);
        }
        x = px;
        y = py;
        d -= 1;
    }
    while x > 0 && y > 0 {
        ops.push(Op::Eq);
        x -= 1;
        y -= 1;
    }
    ops.reverse();
    ops
}

/// Render a unified diff of `a` -> `b` under `name`.
pub fn unified_diff(name: &str, a: &[u8], b: &[u8]) -> String {
    let x = split_lines(&String::from_utf8_lossy(a));
    let y = split_lines(&String::from_utf8_lossy(b));
    let ops = myers(&x, &y);
    const CTX: usize = 3;
    #[derive(Clone, Copy)]
    struct Seq {
        kind: u8,
        line: usize,
        i: usize,
        j: usize,
    }
    let mut seq = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    for o in ops {
        match o {
            Op::Eq => {
                seq.push(Seq {
                    kind: b' ',
                    line: i,
                    i,
                    j,
                });
                i += 1;
                j += 1;
            }
            Op::Del => {
                seq.push(Seq {
                    kind: b'-',
                    line: i,
                    i,
                    j,
                });
                i += 1;
            }
            Op::Add => {
                seq.push(Seq {
                    kind: b'+',
                    line: j,
                    i,
                    j,
                });
                j += 1;
            }
        }
    }
    let mut out = format!("--- {name}\n+++ {name} (after)\n");
    let mut k = 0;
    while k < seq.len() {
        if seq[k].kind == b' ' {
            k += 1;
            continue;
        }
        let start = k.saturating_sub(CTX);
        let mut end = k;
        let mut last = k;
        while end < seq.len() {
            if seq[end].kind != b' ' {
                last = end;
            } else if end - last > 2 * CTX {
                break;
            }
            end += 1;
        }
        let stop = (last + CTX + 1).min(seq.len());
        let (mut na, mut nb) = (0, 0);
        for o in &seq[start..stop] {
            if o.kind != b'+' {
                na += 1;
            }
            if o.kind != b'-' {
                nb += 1;
            }
        }
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            seq[start].i + 1,
            na,
            seq[start].j + 1,
            nb
        ));
        for o in &seq[start..stop] {
            out.push(o.kind as char);
            let text = if o.kind == b'+' {
                &y[o.line]
            } else {
                &x[o.line]
            };
            out.push_str(text);
            out.push('\n');
        }
        k = stop;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shows_only_the_change() {
        let mut a = String::new();
        let mut b = String::new();
        for i in 0..200 {
            a.push_str("line\n");
            b.push_str("line\n");
            if i == 100 {
                b.push_str("added\n");
            }
        }
        let d = unified_diff("f", a.as_bytes(), b.as_bytes());
        assert!(d.lines().count() <= 12, "diff:\n{d}");
        assert!(d.contains("+added"));
    }
}
