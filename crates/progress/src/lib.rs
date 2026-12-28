/// Progress reporter: prints a line per stage.
pub struct Progress {
    pub stage: usize,
    pub total: usize,
}

impl Progress {
    pub fn new(total: usize) -> Self {
        Self { stage: 0, total }
    }
    pub fn next(&mut self, name: &str) {
        self.stage += 1;
        eprintln!("[{}/{}] {name}", self.stage, self.total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advances() {
        let mut p = Progress::new(2);
        p.next("one");
        assert_eq!(p.stage, 1);
    }
}
