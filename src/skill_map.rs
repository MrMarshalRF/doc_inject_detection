//! Static package inventory. No host path resolution or network requests.
use super::Report;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize, Default)]
pub struct SkillMap {
    pub package: String,
    pub complete_input: bool,
    pub instructions: Vec<String>,
    pub hooks: Vec<String>,
    pub configurations: Vec<String>,
    pub scripts: Vec<String>,
    pub links: Vec<SkillLink>,
    pub permissions: Vec<SkillPermission>,
}

#[derive(Debug, Serialize)]
pub struct SkillLink {
    pub source: String,
    pub line: usize,
    pub raw: String,
    pub target: Option<String>,
    pub relation: &'static str,
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SkillPermission {
    pub source: String,
    pub line: usize,
    pub kind: &'static str,
    pub value: String,
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn resolve(path: &str, raw: &str, root: &str, files: &BTreeSet<String>, complete: bool) -> (&'static str, Option<String>) {
    if raw.contains("://") || raw.starts_with("mailto:") {return ("external_url", None);}
    if raw.starts_with(['/', '\\', '~']) || raw.as_bytes().get(1) == Some(&b':') {
        return ("outside_package", None);
    }
    let mut value = raw.replace('\\', "/");
    if let Some(relative) = value.strip_prefix("<path-to-skill>/").or_else(|| value.strip_prefix("$SKILL_DIR/")) {
        value = format!("{root}{relative}");
    } else if value.starts_with('$') {
        let scope = format!("skills/{root}");
        if !root.is_empty() && value.contains(&scope) {
            value = value.split_once(&scope).map(|(_, s)| format!("{root}{s}")).unwrap_or_default();
        } else {return ("dynamic", None);}
    } else if !path.split('/').any(|component| matches!(component, "hooks" | "agents")) {
        let directory = path.rsplit_once('/').map(|(dir,_)| dir).unwrap_or_default();
        if !directory.is_empty() {value = format!("{directory}/{value}");}
    } else if !value.starts_with(root) {
        value = format!("{root}{value}");
    }
    let mut components = Vec::new();
    for part in value.split('/') {
        match part {
            "" | "." => {}
            ".." if components.pop().is_none() => return ("outside_package", None),
            ".." => {}
            other => components.push(other),
        }
    }
    let target = components.join("/");
    if !target.starts_with(root) {return ("outside_package", None);}
    if !complete {return ("not_supplied", Some(target));}
    if files.contains(&target) {("resolved", Some(target))} else {("missing", Some(target))}
}

fn permission(map: &mut SkillMap, source: &str, line: usize, kind: &'static str, value: &str) {
    if map.permissions.len() >= 256 {return;}
    map.permissions.push(SkillPermission {
        source: source.to_owned(), line, kind, value: value.chars().take(256).collect(),
    });
}

pub(super) fn collect(report: &mut Report, texts: &[(String, String)], paths: &[String], complete: bool) {
    let files: BTreeSet<_> = paths.iter().cloned().collect();
    let roots = files.iter().filter(|path| leaf(path).eq_ignore_ascii_case("SKILL.md"))
        .map(|s| s[..s.len()-leaf(s).len()].to_string()).collect::<Vec<_>>();
    if roots.len() > 64 {report.limitations.insert("skill_package_limit");return;}
    let mut maps: BTreeMap<String, SkillMap> = BTreeMap::new();
    let text_by_file = texts.iter().map(|(name,body)|(name.as_str(),body.as_str())).collect::<BTreeMap<_,_>>();
    for name in paths {
        let root = roots.iter().filter(|s| name.starts_with(s.as_str())).max_by_key(|s| s.len()).map(String::as_str).unwrap_or_default();
        let map = maps.entry(root.to_owned()).or_insert_with(|| SkillMap {
            package: root.to_owned(), complete_input: complete, ..Default::default()
        });
        let lower = name.to_ascii_lowercase();
        let file = leaf(&lower);
        let hook = lower.split('/').any(|p| p == "hooks") || matches!(file, "hooks.json" | "hooks.yaml");
        let script = lower.split('/').any(|p| matches!(p, "scripts" | "bin")) || super::commands::executable_name(&lower);
        if matches!(file, "skill.md" | "agents.md" | "agents.override.md" | "claude.md" | "gemini.md") {
            map.instructions.push(name.clone());
        }
        if hook {map.hooks.push(name.clone());}
        if script {map.scripts.push(name.clone());}
        if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".toml") {
            map.configurations.push(name.clone());
        }
        let Some(text) = text_by_file.get(name.as_str()) else {continue};
        let mut active_key = None;
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            let trim = line.trim();
            let declaration = if lower.ends_with(".toml") {
                trim.split_once('=')
            } else {trim.split_once(':')};
            if let Some((key, value)) = declaration {
                let key = key.trim().trim_matches(['"', '\'']);
                let kind = match key {
                    "allowed-tools" | "allowed_tools" => Some("allowed_tools"),
                    "permissions" | "permission" => Some("permissions"),
                    "hooks" | "hook" => Some("hooks"),
                    "mcp_servers" | "mcpServers" => Some("mcp"),
                    "sandbox" | "sandbox_mode" | "approval_policy" => Some("execution_policy"),
                    "network" | "network_access" => Some("network"),
                    _ => None,
                };
                if let Some(kind) = kind {
                    permission(map, name, number, kind, value.trim());
                    active_key = Some(kind);
                } else if !line.starts_with(char::is_whitespace) {active_key = None;}
            } else if let Some(kind) = active_key {
                if trim.starts_with('-') {permission(map, name, number, kind, trim);}
                else if !trim.is_empty() {active_key = None;}
            }
            let mut previous = String::new();
            let clean = line.replace("<path-to-skill>/", "$SKILL_DIR/");
            for word in clean.split(|c: char| c.is_whitespace() || "'\"\u{60}()[]{};,|=&".contains(c)) {
                let raw = word.trim_matches(|c: char| matches!(c, ':' | '*' | ',')).trim_end_matches('.');
                if raw.is_empty() {continue;}
                let path = raw.trim_end_matches(['>', ':']);
                let invocation = matches!(previous.as_str(), "run" | "execute" | "python" | "python3" | "node" | "bash" | "sh" | "pwsh" | "call" | "запусти");
                let candidate = path.contains("://") || ["./", "../", "~/", "$"].iter().any(|prefix| path.starts_with(prefix))
                    || path.as_bytes().get(1..3) == Some(b":\\") || super::commands::executable_name(path)
                    || path.rsplit('/').next().is_some_and(|part| part.rsplit_once('.').is_some_and(|(_, ext)| matches!(ext.to_ascii_lowercase().as_str(),
                        "md" | "yaml" | "yml" | "toml" | "json" | "txt" | "ipynb" | "svg" | "png" | "jpg" | "ts" | "tsx" | "xml" | "css" | "html" | "ini" | "cfg")))
                    || (invocation || hook) && path.contains(['/', '\\']);
                if candidate && path.len() > 1 && path.len() <= 512 && !path.starts_with("//") && !path.starts_with('#') {
                    if map.links.len() >= 2048 {
                        report.limitations.insert("skill_link_limit");
                        break;
                    }
                    let (status, target) = resolve(name, path, root, &files, complete);
                    let relation = if hook {"hook"}
                        else if invocation {"invocation"}
                        else if path.ends_with(".md") {"instruction_reference"} else {"reference"};
                    if status == "outside_package" && matches!(relation, "invocation" | "hook") {
                        report.flag(name, "skill_external_path");
                    }
                    if status == "outside_package" && !matches!(relation, "invocation" | "hook") {
                        report.flag(name, "skill_external_reference");
                    }
                    if status == "missing" && matches!(relation, "invocation" | "hook") {report.flag(name, "skill_missing_target");}
                    map.links.push(SkillLink {source:name.clone(),line:number,raw:path.to_owned(),target,relation,status});
                }
                previous = path.to_lowercase();
            }
        }
    }
    for map in maps.into_values() {
        if map.permissions.len() >= 256 {report.limitations.insert("skill_permission_limit");}
        report.skill_maps.push(map);
    }
}
