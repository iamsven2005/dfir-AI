//! Port of `.reference/internal/ioc/feeds.go`: STIX 2.1 and MISP parsing.
//!
//! STIX indicator objects with a pattern made of simple comparisons.
//! Each `[object:path = 'value']` (or MATCHES for process:command_line)
//! becomes one indicator; AND/OR/FOLLOWEDBY structure is flattened,
//! which is the conservative reading for "has this machine seen any of
//! these". MISP: an event (or `{"response":[{"Event":…}]}`) with
//! `Attribute[]` and `Object[].Attribute[]`.

use crate::{
    Incident, Indicator, KIND_COMMAND_REGEX, KIND_DOMAIN, KIND_PATH, KIND_REPO_NAME, KIND_SHA256,
    KIND_STRING, KIND_URL,
};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

static STIX_CMP_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"\[?\s*([a-z0-9-]+):([A-Za-z0-9_.'\- ]+?)\s*(=|MATCHES|LIKE)\s*'((?:[^'\\]|\\.)*)'")
        .expect("static STIX pattern")
});

#[derive(Deserialize)]
struct StixBundle {
    #[serde(default)]
    id: String,
    #[serde(default)]
    objects: Vec<StixObject>,
}

#[derive(Deserialize)]
struct StixObject {
    #[serde(rename = "type", default)]
    obj_type: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    pattern_type: String,
}

/// Parses a STIX 2.1 bundle into one incident.
pub fn parse_stix(text: &str, origin: &str) -> Result<(Vec<Incident>, usize), String> {
    let bundle: StixBundle = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut inc = Incident {
        id: format!(
            "stix:{}",
            bundle.id.strip_prefix("bundle--").unwrap_or(&bundle.id)
        ),
        title: format!(
            "STIX bundle {}",
            Path::new(origin)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ),
        ..Default::default()
    };
    let mut skipped = 0usize;
    for o in &bundle.objects {
        match o.obj_type.as_str() {
            "report" | "campaign" | "intrusion-set" => {
                if inc.summary.is_empty() && !o.name.is_empty() {
                    inc.title = o.name.clone();
                    inc.summary = o.description.clone();
                }
                continue;
            }
            "indicator" => {}
            _ => continue,
        }
        if !o.pattern_type.is_empty() && o.pattern_type != "stix" {
            skipped += 1;
            continue;
        }
        let mut found = false;
        for caps in STIX_CMP_RE.captures_iter(&o.pattern) {
            found = true;
            let obj = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let prop = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            let op = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            let val = caps
                .get(4)
                .map(|m| m.as_str().replace("\\'", "'"))
                .unwrap_or_default();
            match stix_indicator(obj, prop, op, &val) {
                Some(mut ind) => {
                    ind.note = o.name.clone();
                    inc.indicators.push(ind);
                }
                None => skipped += 1,
            }
        }
        if !found {
            skipped += 1;
        }
    }
    Ok((vec![inc], skipped))
}

fn stix_indicator(obj: &str, prop: &str, op: &str, val: &str) -> Option<Indicator> {
    let mut ind = Indicator::default();
    match () {
        _ if (obj == "domain-name" || obj == "ipv4-addr" || obj == "ipv6-addr")
            && prop == "value"
            && op == "=" =>
        {
            ind.kind = KIND_DOMAIN.into();
            ind.value = val.into();
            Some(ind)
        }
        _ if obj == "url" && prop == "value" && op == "=" => {
            ind.kind = KIND_URL.into();
            ind.value = val.into();
            Some(ind)
        }
        _ if obj == "file" && prop == "name" && op == "=" => {
            ind.kind = KIND_PATH.into();
            ind.value = val.into();
            Some(ind)
        }
        _ if obj == "file"
            && (prop.starts_with("hashes.") && prop.to_uppercase().contains("SHA-256")
                || prop.eq_ignore_ascii_case("hashes.SHA256")) =>
        {
            ind.kind = KIND_SHA256.into();
            ind.value = val.into();
            Some(ind)
        }
        _ if obj == "process" && prop == "command_line" && op == "MATCHES" => {
            ind.kind = KIND_COMMAND_REGEX.into();
            ind.value = val.into();
            Some(ind)
        }
        _ if obj == "process" && prop == "command_line" && op == "=" => {
            ind.kind = KIND_STRING.into();
            ind.value = val.into();
            Some(ind)
        }
        _ => None,
    }
}

#[derive(Clone, Deserialize)]
struct MispAttr {
    #[serde(default)]
    #[serde(rename = "type")]
    attr_type: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct MispEvent {
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    info: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    #[serde(rename = "Attribute")]
    attribute: Vec<MispAttr>,
    #[serde(default)]
    #[serde(rename = "Object")]
    object: Vec<MispObject>,
}

#[derive(Deserialize)]
struct MispObject {
    #[serde(default)]
    #[serde(rename = "Attribute")]
    attribute: Vec<MispAttr>,
}

#[derive(Deserialize)]
struct MispEnvelope {
    #[serde(default)]
    #[serde(rename = "Event")]
    event: Option<MispEvent>,
    #[serde(default)]
    response: Vec<MispResponse>,
}

#[derive(Deserialize)]
struct MispResponse {
    #[serde(rename = "Event")]
    event: MispEvent,
}

/// Parses a MISP event (or `{"response":[...]}`) into incidents.
pub fn parse_misp(text: &str, origin: &str) -> Result<(Vec<Incident>, usize), String> {
    let _ = origin;
    let one: MispEnvelope = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut evs: Vec<MispEvent> = Vec::new();
    if let Some(e) = one.event {
        evs.push(e);
    }
    evs.extend(one.response.into_iter().map(|r| r.event));
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for e in evs {
        let id = if e.uuid.is_empty() {
            e.id.clone()
        } else {
            e.uuid.clone()
        };
        let mut inc = Incident {
            id: format!("misp:{id}"),
            title: e.info.clone(),
            first_seen: e.date.clone(),
            ..Default::default()
        };
        let mut attrs = e.attribute.clone();
        for o in &e.object {
            attrs.extend(o.attribute.iter().cloned());
        }
        for a in &attrs {
            let inds = misp_indicators(a);
            if inds.is_empty() {
                skipped += 1;
            }
            inc.indicators.extend(inds);
        }
        out.push(inc);
    }
    Ok((out, skipped))
}

fn misp_indicators(a: &MispAttr) -> Vec<Indicator> {
    let v = &a.value;
    let ind = |kind: &str| Indicator {
        kind: kind.to_string(),
        value: v.clone(),
        ..Default::default()
    };
    match a.attr_type.as_str() {
        "domain" | "hostname" | "ip-dst" | "ip-src" => vec![ind(KIND_DOMAIN)],
        "domain|ip" | "ip-dst|port" => vec![Indicator {
            kind: KIND_DOMAIN.into(),
            value: v.split('|').next().unwrap_or(v).to_string(),
            ..Default::default()
        }],
        "url" | "uri" => vec![ind(KIND_URL)],
        "link" => Vec::new(), // references, not observables
        "sha256" => vec![ind(KIND_SHA256)],
        "filename" => vec![ind(KIND_PATH)],
        "filename|sha256" => {
            let mut parts = v.splitn(2, '|');
            match (parts.next(), parts.next()) {
                (Some(p), Some(h)) => vec![
                    Indicator {
                        kind: KIND_PATH.into(),
                        value: p.to_string(),
                        ..Default::default()
                    },
                    Indicator {
                        kind: KIND_SHA256.into(),
                        value: h.to_string(),
                        file_name: crate::path_basename(p).to_string(),
                        ..Default::default()
                    },
                ],
                _ => Vec::new(),
            }
        }
        "email-dst" | "email-src" => vec![ind(KIND_STRING)],
        "github-repository" => vec![ind(KIND_REPO_NAME)],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stix_and_misp() {
        let stix = r#"{"type":"bundle","id":"bundle--1","objects":[
         {"type":"indicator","id":"indicator--a","name":"c2","pattern_type":"stix","pattern":"[domain-name:value = 'evil[.]example'] OR [url:value = 'hxxps://evil.example/drop']"},
         {"type":"indicator","id":"indicator--b","pattern":"[file:hashes.'SHA-256' = '46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09']"},
         {"type":"indicator","id":"indicator--c","pattern":"[process:command_line MATCHES '(?i)curl .*\\\\| *sh']"},
         {"type":"indicator","id":"indicator--d","pattern":"[network-traffic:dst_port = 4444]"}]}"#;
        let (incs, skipped) = crate::parse(stix, "t.json").unwrap();
        assert_eq!(incs.len(), 1);
        assert_eq!(incs[0].indicators.len(), 4);
        assert_eq!(skipped, 1);
        assert_eq!(incs[0].indicators[0].value, "evil.example");
        assert_eq!(incs[0].indicators[1].value, "evil.example/drop");

        let misp = r#"{"Event":{"uuid":"u1","info":"test","date":"2026-01-01","Attribute":[{"type":"domain","value":"bad.example"},{"type":"filename|sha256","value":"payload.js|46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09"},{"type":"comment","value":"hello there"}]}}"#;
        let (incs, skipped) = crate::parse(misp, "m.json").unwrap();
        assert_eq!(incs.len(), 1);
        assert_eq!(incs[0].indicators.len(), 3);
        assert_eq!(skipped, 1);
        assert_eq!(incs[0].indicators[1].kind, KIND_PATH);
        assert_eq!(incs[0].indicators[2].kind, KIND_SHA256);
        assert_eq!(incs[0].indicators[2].file_name, "payload.js");
    }

    #[test]
    fn stix_report_names_incident() {
        let stix = r#"{"type":"bundle","id":"bundle--9","objects":[
         {"type":"report","name":"My Report","description":"desc"},
         {"type":"indicator","id":"i","pattern":"[domain-name:value = 'x.example']"}]}"#;
        let (incs, _) = crate::parse(stix, "r.json").unwrap();
        assert_eq!(incs[0].title, "My Report");
        assert_eq!(incs[0].summary, "desc");
    }
}
