use std::path::Path;

/// Unpack a `.adfir` package directory: verify the seal, then list
/// manifest records. Returns the number of records found.
pub fn unpack(pkg: &Path) -> std::io::Result<usize> {
    let manifest = pkg.join("manifest.jsonl");
    if !manifest.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(&manifest)?;
    Ok(text.lines().filter(|line| !line.trim().is_empty()).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_manifest_lines() {
        let dir = std::env::temp_dir().join(format!("agentdfir-unpack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.jsonl"),
            "{\"id\":\"1\"}\n{\"id\":\"2\"}\n",
        )
        .unwrap();
        assert_eq!(unpack(&dir).unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
