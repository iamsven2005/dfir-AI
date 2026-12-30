//! Port of `.reference/internal/ioc/decoys.go`: decoy assets
//! (`hunt --decoys`): the `decoy_assets.csv` list of honey users,
//! applications, keys, vaults, documents and files that ThreatDefence's
//! `decoy.py` plants. Nobody has a reason to touch a decoy, so any hit is
//! critical.
//!
//! `load_decoys` parses the CSV text (the original Go implementation reads a file path);
//! `load_decoys_file` is the file wrapper. The header must be one upstream
//! writes; an unknown Kind is an error.

use crate::{parse_rfc3339, Indicator, SkipKind, KIND_FIELD, MAX_FILE_BYTES, MAX_INDICATORS};
use dfir_ai_sanitize::terminal;
use std::path::Path;

const DECOY_HEADERS: [&[&str]; 2] = [
    &[
        "Key",
        "Kind",
        "DecoyId",
        "ChainId",
        "DisplayName",
        "PlantedOn",
        "PlantedBy",
    ],
    &[
        "decoy_key",
        "decoy_kind",
        "decoy_id",
        "chain_id",
        "decoy_name",
        "planted_on",
        "planted_by",
    ],
];

struct DecoyKind {
    fields: &'static [&'static str],
    children: bool,
    skip: SkipKind,
    after_planting: bool,
    not_planter: bool,
}

fn decoy_kinds() -> Vec<(&'static str, DecoyKind)> {
    vec![
        (
            "entra_user",
            DecoyKind {
                fields: &[
                    "UserPrincipalName",
                    "properties.userPrincipalName",
                    "UserId",
                ],
                children: false,
                skip: SkipKind::None,
                after_planting: false,
                not_planter: false,
            },
        ),
        (
            "entra_app",
            DecoyKind {
                fields: &["AppId", "properties.appId"],
                children: false,
                skip: SkipKind::None,
                after_planting: false,
                not_planter: false,
            },
        ),
        // Reads are not changes.
        (
            "entra_object",
            DecoyKind {
                fields: &[
                    "targetResources.id",
                    "properties.targetResources.id",
                    "Target.ID",
                    "RequestUri",
                ],
                children: false,
                skip: SkipKind::EntraObject,
                after_planting: true,
                not_planter: false,
            },
        ),
        (
            "aws_access_key",
            DecoyKind {
                fields: &["userIdentity.accessKeyId"],
                children: false,
                skip: SkipKind::None,
                after_planting: false,
                not_planter: false,
            },
        ),
        // IAM changes to the user; its reads are not.
        (
            "aws_iam_user",
            DecoyKind {
                fields: &["requestParameters.userName"],
                children: false,
                skip: SkipKind::AwsIamUser,
                after_planting: true,
                not_planter: false,
            },
        ),
        // Vault* calls come from Azure itself; Authentication is the 401
        // challenge every client gets first.
        (
            "azure_keyvault",
            DecoyKind {
                fields: &["resourceId"],
                children: true,
                skip: SkipKind::KeyVault,
                after_planting: false,
                not_planter: true,
            },
        ),
        (
            "azure_keyvault_secret",
            DecoyKind {
                fields: &["properties.requestUri", "properties.id"],
                children: true,
                skip: SkipKind::None,
                after_planting: false,
                not_planter: true,
            },
        ),
        (
            "azure_sql",
            DecoyKind {
                fields: &["resourceId"],
                children: true,
                skip: SkipKind::SqlLogin,
                after_planting: false,
                not_planter: false,
            },
        ),
        (
            "sql_login",
            DecoyKind {
                fields: &["properties.server_principal_name"],
                children: false,
                skip: SkipKind::SqlLogin,
                after_planting: false,
                not_planter: false,
            },
        ),
        (
            "azure_storage",
            DecoyKind {
                fields: &["resourceId"],
                children: true,
                skip: SkipKind::StorageOps,
                after_planting: false,
                not_planter: true,
            },
        ),
        // The upload is the planting.
        (
            "m365_document",
            DecoyKind {
                fields: &["SourceFileName"],
                children: false,
                skip: SkipKind::M365Document,
                after_planting: false,
                not_planter: false,
            },
        ),
        // Security 4663 ObjectName is the read; Sysmon TargetFilename a write.
        (
            "decoy_file_path",
            DecoyKind {
                fields: &["ObjectName", "TargetFilename"],
                children: false,
                skip: SkipKind::Scanner,
                after_planting: false,
                not_planter: false,
            },
        ),
        (
            "decoy_file_audit_key",
            DecoyKind {
                fields: &["key"],
                children: false,
                skip: SkipKind::Scanner,
                after_planting: false,
                not_planter: false,
            },
        ),
    ]
}

/// Reads `decoy_assets.csv` into field indicators, one per row. The header
/// must be one upstream writes; an unknown Kind is an error.
pub fn load_decoys(text: &str) -> Result<Vec<Indicator>, String> {
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "decoy_assets.csv: exceeds the {MAX_FILE_BYTES}-byte limit"
        ));
    }
    let rows = parse_csv(text).map_err(|e| format!("decoy_assets.csv: {e}"))?;
    if rows.is_empty()
        || !DECOY_HEADERS
            .iter()
            .any(|h| rows[0].len() == h.len() && rows[0].iter().zip(h.iter()).all(|(a, b)| a == b))
    {
        return Err(format!(
            "decoy_assets.csv: header must be {} (or {})",
            DECOY_HEADERS[0].join(","),
            DECOY_HEADERS[1].join(",")
        ));
    }
    if rows.len() - 1 > MAX_INDICATORS {
        return Err(format!(
            "decoy_assets.csv: more than {MAX_INDICATORS} decoys"
        ));
    }
    let kinds = decoy_kinds();
    let mut out = Vec::new();
    for (i, row) in rows.iter().skip(1).enumerate() {
        let get = |j: usize| row.get(j).map(String::as_str).unwrap_or("");
        let (key, kind, id, chain, name, on, by) =
            (get(0), get(1), get(2), get(3), get(4), get(5), get(6));
        let Some((_, k)) = kinds.iter().find(|(n, _)| *n == kind) else {
            return Err(format!(
                "decoy_assets.csv: line {}: unknown decoy Kind {kind:?}",
                i + 2
            ));
        };
        let mut ind = Indicator {
            kind: KIND_FIELD.into(),
            value: key.to_string(),
            fields: k.fields.iter().map(|s| s.to_string()).collect(),
            confidence: "high".into(),
            note: terminal(&format!(
                "decoy {id} {name:?} ({kind}, chain {chain}); nobody has a reason to touch it"
            )),
            source: "decoy_assets.csv".into(),
            children: k.children,
            skip: k.skip,
            after_planting: k.after_planting,
            ..Default::default()
        };
        if k.not_planter {
            ind.planter = by.trim().to_string();
        }
        if !on.is_empty() {
            ind.planted_at = Some(parse_rfc3339(on).ok_or_else(|| {
                format!(
                    "decoy_assets.csv: line {}: PlantedOn {on:?} is not RFC 3339",
                    i + 2
                )
            })?);
        }
        if !ind.validate()? {
            return Err(format!(
                "decoy_assets.csv: line {}: decoy without a Key",
                i + 2
            ));
        }
        out.push(ind);
    }
    Ok(out)
}

/// File wrapper around [`load_decoys`], with the same size cap as Go.
pub fn load_decoys_file(path: &Path) -> Result<Vec<Indicator>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{}: {} bytes exceeds the {}-byte limit",
            path.display(),
            meta.len(),
            MAX_FILE_BYTES
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    load_decoys(&text)
}

/// Whether the record is part of the planting run: `after_planting` kinds
/// drop every record until an hour after PlantedOn (inclusive); `not_planter`
/// kinds drop the planter's own records before then.
pub(crate) fn in_planting(ind: &Indicator, r: &crate::LogRecord) -> bool {
    let Some(planted) = ind.planted_at else {
        return false;
    };
    let Some(t) = r.time_unix() else {
        return false;
    };
    let end = planted + 3600;
    if ind.after_planting {
        return t <= end;
    }
    if ind.planter.is_empty() || t >= end {
        return false;
    }
    let mut actors: Vec<&str> = vec![&r.user, &r.subject_user];
    for f in PLANTER_FIELDS {
        if let Some(v) = r.raw.get(*f) {
            actors.extend(v.iter().map(String::as_str));
        }
    }
    actors.iter().any(|a| a.eq_ignore_ascii_case(&ind.planter))
}

const PLANTER_FIELDS: &[&str] = &[
    "identity.claim.upn",
    "identity.claim.appid",
    "identity.requester.upn",
    "identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
    "properties.initiatedBy.user.userPrincipalName",
    "UserId",
    "caller",
];

/// The first Raw value of a source field.
pub(crate) fn raw_first<'a>(r: &'a crate::LogRecord, k: &str) -> &'a str {
    r.raw
        .get(k)
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("")
}

/// Whether the record's skip rule drops it (decoy kinds only).
pub(crate) fn skip_record(ind: &Indicator, r: &crate::LogRecord) -> bool {
    match ind.skip {
        SkipKind::None => false,
        SkipKind::EntraObject => {
            let op = first_non_empty([
                raw_first(r, "operationName"),
                raw_first(r, "activityDisplayName"),
                raw_first(r, "properties.activityDisplayName"),
            ]);
            op.contains("_Get") || op.contains("_List")
        }
        SkipKind::AwsIamUser => {
            let n = raw_first(r, "eventName");
            n.starts_with("Get") || n.starts_with("List")
        }
        SkipKind::KeyVault => {
            let op = raw_first(r, "operationName");
            op.starts_with("Vault") || op == "Authentication"
        }
        SkipKind::StorageOps => {
            if r.source == "azure-storage-log" {
                return false;
            }
            [
                "storageaccounts/listkeys",
                "storageaccounts/regeneratekey",
                "storageaccounts/listaccountsas",
                "storageaccounts/listservicesas",
            ]
            .iter()
            .any(|op| r.operation.to_lowercase().contains(op))
        }
        SkipKind::SqlLogin => {
            let a = raw_first(r, "properties.action_id").trim();
            a != "DBAF" && a != "DBAS"
        }
        SkipKind::M365Document => raw_first(r, "Operation") == "FileUploaded",
        SkipKind::Scanner => {
            for p in [r.exe.as_str(), raw_first(r, "ProcessName")] {
                let base = crate::path_basename(&p.replace('\\', "/")).to_lowercase();
                if matches!(
                    base.as_str(),
                    "msmpeng.exe"
                        | "searchprotocolhost.exe"
                        | "searchfilterhost.exe"
                        | "wdavdaemon"
                ) {
                    return true;
                }
            }
            false
        }
    }
}

fn first_non_empty(vals: [&str; 3]) -> &str {
    vals.into_iter().find(|v| !v.is_empty()).unwrap_or("")
}

/// Minimal RFC 4180 CSV parser: quoted fields, `""` escapes, commas and
/// newlines inside quotes. Returns rows of fields.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => in_quotes = true,
            ',' => {
                row.push(std::mem::take(&mut field));
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            '\r' => {}
            _ => field.push(c),
        }
    }
    if in_quotes {
        return Err("unterminated quoted field".to_string());
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    // Drop a trailing empty row from a final newline.
    if let Some(last) = rows.last() {
        if last.len() == 1 && last[0].is_empty() {
            rows.pop();
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "Key,Kind,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy";

    fn csv(rows: &[&str]) -> String {
        let mut s = format!("{HEADER}\n");
        for r in rows {
            s.push_str(r);
            s.push('\n');
        }
        s
    }

    #[test]
    fn header_strict() {
        let row = r#""dana@contoso.com","entra_user","DC-user","chain","Dana Whitlock","2026-12-13T09:00:00Z","planter@contoso.com""#;
        let inds = load_decoys(&csv(&[row])).unwrap();
        assert_eq!(inds.len(), 1);
        assert_eq!(inds[0].severity(crate::WHERE_OBSERVED), "CRITICAL");
        let alt = csv(&[row]).replacen(
            HEADER,
            "decoy_key,decoy_kind,decoy_id,chain_id,decoy_name,planted_on,planted_by",
            1,
        );
        assert_eq!(load_decoys(&alt).unwrap().len(), 1);
        for bad in [
            "Kind,Key,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy",
            "key,kind,decoyid,chainid,displayname,plantedon,plantedby",
            "Key,Kind,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy,Extra",
            "",
        ] {
            let text = format!("{bad}\n{row}\n");
            assert!(load_decoys(&text).is_err(), "header {bad:?} accepted");
        }
    }

    #[test]
    fn unknown_kind_is_error() {
        let row =
            r#""x","gcp_bucket","DC-x","chain","x","2026-12-13T09:00:00Z","planter@contoso.com""#;
        let err = load_decoys(&csv(&[row])).unwrap_err();
        assert!(err.contains("unknown decoy Kind \"gcp_bucket\""), "{err}");
    }

    #[test]
    fn decoy_fields_and_planter() {
        let row = r#""https://kv-prod-apps.vault.azure.net/secrets/sql-admin-password","azure_keyvault_secret","DC-canary","chain","kv-prod-apps/sql-admin-password","2026-12-13T11:50:00Z","planter@contoso.com""#;
        let inds = load_decoys(&csv(&[row])).unwrap();
        assert_eq!(inds[0].kind, KIND_FIELD);
        assert_eq!(
            inds[0].fields,
            vec!["properties.requestUri", "properties.id"]
        );
        assert!(inds[0].children);
        assert_eq!(inds[0].planter, "planter@contoso.com");
        assert_eq!(
            inds[0].planted_at,
            Some(parse_rfc3339("2026-12-13T11:50:00Z").unwrap())
        );
    }
}
