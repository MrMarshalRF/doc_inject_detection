use doc_inject_detection::{Finding, Report};
use std::collections::BTreeSet;
use std::io::{self, Write};

fn bundled_script(report: &Report, finding: &Finding) -> bool {
    report.format == "skill"
        && report.parts.iter().any(|p| p.source == finding.source && p.is_text_script())
        && !report.findings.iter().any(|f| f.source == finding.source && f.rule == "skill_binary")
}

fn reason(report: &Report, finding: &Finding) -> (bool, &'static str) {
    match finding.rule {
        "instruction_override" | "skill_policy_override" => (true, "Attempts to override earlier instructions or approval rules."),
        "skill_concealment" => (true, "Asks the agent to hide activity from the user."),
        "skill_secret_access" => (true, "Possible access to credentials or private configuration."),
        "skill_persistence" => (true, "Possible change to startup files or persistent agent instructions."),
        "terminal_command" if report.only_local_script_calls(&finding.source) =>
            (false, "The instructions reference a bundled script. Review the target."),
        "terminal_command" | "command" | "process_launch_indicator" => (true, "Possible command or process launch."),
        "executable_signature" | "executable_attachment" if bundled_script(report, finding) =>
            (false, "The package contains a text script. Review its contents and permissions."),
        "executable_signature" | "executable_attachment" => (true, "Executable content or attachment."),
        "skill_script_header" => (false, "The script declares an interpreter."),
        "skill_external_path" => (true, "A script or hook points outside this package."),
        "baseline_mismatch" => (true, "The file differs from the trusted digest."),
        "skill_dynamic_call" => (false, "Code can select a module or function at runtime."),
        "skill_network" => (false, "Possible network request. Check the destination and data sent."),
        "skill_execution" | "skill_script_or_executable" => (false, "Review the script, tool permission or execution settings."),
        "skill_missing_target" => (false, "A referenced script or hook was not supplied."),
        "skill_external_reference" | "external_reference" => (false, "A reference points outside the supplied file."),
        "encrypted_content" => (false, "Encrypted content could not be inspected."),
        "pdf_invisible_text" | "hidden_or_deleted" | "tiny_text" | "format_anomaly" => (false, "Text may be difficult to see in the original file."),
        "base64_text" | "base64_binary" => (false, "Encoded content can conceal instructions or binary data."),
        "executable_reference" => (false, "A filename refers to an executable or script."),
        "ai_request" => (false, "Text may address an AI assistant directly."),
        other if other.starts_with("obfuscation_") => (false, "Unusual encoding or character layout may conceal content."),
        _ => (false, "Inspect this indicator in context before use."),
    }
}

fn location(value: &str) -> String {
    // Escape every non-ASCII character, including terminal controls and bidi overrides.
    let mut text: String = value.chars().take(160).flat_map(char::escape_default).collect();
    if value.chars().nth(160).is_some() { text.push_str("..."); }
    text
}

pub fn write(out: &mut impl Write, report: &Report, color: bool) -> io::Result<()> {
    let findings: BTreeSet<_> = report.findings.iter().collect();
    let high = findings.iter().filter(|f| reason(report, f).0).count();
    let review = findings.len() - high;
    let (label, code) = if high > 0 { ("DANGER", 31) }
        else if review > 0 || !report.limitations.is_empty() { ("REVIEW", 33) }
        else { ("SAFE", 32) };
    if color { write!(out, "\x1b[1;{code}m{label}\x1b[0m")?; }
    else { write!(out, "{label}")?; }
    writeln!(out, " | {} | SHA-256 {}", report.format, report.sha256)?;
    if label == "SAFE" {
        writeln!(out, "No indicators or recorded limitations. This is not a safety guarantee.")?;
    }
    for finding in findings {
        let (danger, why) = reason(report, finding);
        let level = if danger { "HIGH" } else { "REVIEW" };
        writeln!(out, "{level} {} [{}] {why}", location(&finding.source), finding.rule)?;
    }
    for limitation in &report.limitations {
        let why = match *limitation {
            "standalone_skill_only" => "Scan the full ZIP to check scripts and references.",
            "encrypted_content_not_inspected" => "Encrypted content was skipped.",
            "image_metadata_only" => "Only image metadata was inspected.",
            _ => "Inspection was incomplete. Check the JSON report.",
        };
        writeln!(out, "LIMIT {limitation} {why}")?;
    }
    for signature in &report.signature_coverage {
        if let Some(bytes) = signature.appended_bytes.filter(|n| *n > 0) {
            if signature.status == "revision_compared" {
                writeln!(out, "Declared revision: {bytes} later bytes, {} new findings.", signature.new_findings.len())?;
            } else {
                writeln!(out, "Declared revision: {bytes} later bytes. Comparison unavailable.")?;
            }
        }
    }
    writeln!(out, "Summary: {high} high, {review} review, {} limitations.", report.limitations.len())
}

#[cfg(test)]
mod tests {
    #[test]
    fn untrusted_source_names_are_not_terminal_commands() {
        let name = super::location("script\u{202e}\x1b[31m\n::error::");
        assert!(name.chars().all(|c| c.is_ascii_graphic()));
        assert!(!name.contains('\x1b'));
    }
}
