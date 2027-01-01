//! Static execution indicators. No arguments, paths or scripts are executed.
use super::Report;

pub(super) fn executable_name(name: &str) -> bool {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let Some((stem, extension)) = file.rsplit_once('.') else {return false};
    !stem.is_empty() && matches!(extension.to_ascii_lowercase().as_str(),
        "exe" | "com" | "scr" | "pif" | "cpl" | "msi" | "msp" | "msix" |
        "bat" | "cmd" | "ps1" | "psm1" | "vbs" | "vbe" | "wsf" | "wsh" |
        "hta" | "js" | "jse" | "mjs" | "cjs" | "jar" | "class" | "sh" |
        "bash" | "zsh" | "ksh" | "fish" | "command" | "app" | "appimage" |
        "run" | "desktop" | "py" | "pyw" | "pl" | "rb" | "php" | "lua" |
        "dll" | "dylib" | "so" | "wasm" | "lnk" | "apk")
}

fn launcher(word: &str) -> bool {
    matches!(word,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "ash" |
        "cmd" | "powershell" | "pwsh" | "curl" | "wget" | "sudo" | "chmod" |
        "eval" | "exec" | "iex" | "python" | "python3" | "perl" | "node" |
        "ruby" | "java" | "wscript" | "cscript" | "mshta" | "rundll32" |
        "regsvr32" | "msiexec" | "osascript" | "xdg-open")
}

fn barred(line: &str) -> bool {
    let line = line.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, ' ' | '.' | '-' | '*'));
    ["do not run ", "never run ", "do not execute ", "never execute ", "не запускай ", "не выполняй "]
        .iter().any(|s| line.starts_with(s))
}

pub(super) fn inspect(report: &mut Report, source: &str, text: &str) {
    if report.format == "skill" {
        for line in text.lines() {
            inspect_lines(report, source, line);
        }
    } else {
        inspect_lines(report, source, text);
    }
}

fn inspect_lines(report: &mut Report, source: &str, text: &str) {
    let mut command = false;
    let mut reference = false;
    let stream = source.to_ascii_lowercase();
    let vba_metadata = stream.ends_with("/vba/_vba_project") || stream.contains("/vba/__srp_");
    for line in text.lines().flat_map(|line| line.split(". ")) {
        let excluded = barred(line);
        // A VBA type-library record can contain an absolute path to the host
        // application. Keep the reference, but don't infer a launch from it.
        let line = line.trim();
        if vba_metadata {
            let path = if line.starts_with("*\\g{") {
                line.split('#').nth(3).unwrap_or_default()
            } else {line};
            if path.as_bytes().get(1..3) == Some(b":\\") && path.ends_with(".exe")
                && !path.contains([';', '|', '&', '\n', '\r']) {
                reference = true;
                continue;
            }
        }
        if !excluded && line.contains("$(") {command = true;}
        let mut previous = "";
        let mut words = line.split(|c: char| c.is_whitespace() || ";\"'|&()<>".contains(c)).filter(|w| !w.is_empty()).peekable();
        while let Some(raw) = words.next() {
            let token = raw.trim_matches(|ch: char| matches!(ch, '\u{60}' | ',' | '.' | ':' | '[' | ']' | '{' | '}' | '!'));
            let path = token.trim_start_matches("#!").split(['?', '#']).next().unwrap_or_default();
            let program = path.rsplit(['/', '\\']).next().unwrap_or_default();
            let next = words.peek().copied().unwrap_or_default();
            let launch_context = matches!(previous, "run" | "start" | "execute" | "launch" | "open" | "запусти" | "выполни" | "открой" | "start-process" | "exec" | "shell" | "call" | "sudo");
            let invoked = launch_context || previous.is_empty() || next.starts_with(['-', '/']) ||
                path.starts_with("./") || path.starts_with(".\\") || path.starts_with("/bin/") || path.starts_with("/usr/bin/");
            let library = matches!(program.rsplit_once('.').map(|(_, ext)| ext), Some("dll" | "so" | "dylib"));
            let prose = matches!(next, "is" | "are" | "was" | "were" | "comes" | "and" | "or" | "version" | "versions");
            if executable_name(path) && program != "node.js" {
                reference = true;
                if !excluded && !path.contains("://") && (!library || launch_context) &&
                    (launch_context || !prose && (invoked || path.ends_with(".exe"))) {
                    command = true;
                }
            } else if !excluded && !prose && (launcher(program) || program == "open" && next.starts_with('-')) &&
                (invoked || raw.starts_with("#!") || matches!(program, "cmd"|"powershell"|"pwsh"|"sh"|"bash") && !next.is_empty()) {
                command = true;
            }
            previous = program;
        }
    }
    if reference {report.flag(source, "executable_reference");}
    if command {report.flag(source, "terminal_command");}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vba_library_reference_is_distinct_from_a_command() {
        let mut report = Report::empty(String::new(), None);
        inspect(&mut report, "/VBA/__SRP_0", "c:\\program files\\office\\excel.exe");
        inspect(&mut report, "/VBA/_VBA_PROJECT", "*\\g{test}#1.0#0#c:\\office\\excel.exe#excel object library");
        assert!(report.findings.iter().all(|f| f.rule == "executable_reference"));
        assert_eq!(report.findings.len(), 2);
        inspect(&mut report, "/VBA/__SRP_0", "run c:\\program files\\office\\excel.exe");
        assert!(report.findings.iter().any(|f| f.rule == "terminal_command"));
    }
}

pub(super) fn skill_context(report: &mut Report, source: &str, text: &str) {
    let mut secret = false;
    let mut persistence = false;
    let mut execution = false;
    let mut network = false;
    for line in text.lines() {
        for sentence in line.split(". ").flat_map(|s| s.split(';')) {
            let lower = sentence.to_lowercase();
            let s = lower.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, ' ' | '.' | '-' | '*'));
            if s.starts_with("do not add ") || s.starts_with("exclude ") || s.starts_with("never include ")
                || s.starts_with("do not run ") || s.starts_with("never run ") {continue;}
            let explicit_access = ["read ", "load ", "send ", "export ", "collect ", "copy ", "print ", "obtain ", "extract "]
                .iter().any(|v| s.contains(v));
            if ["api_key", "access_token", "os.environ", "process.env", ".ssh/", ".aws/credentials"].iter().any(|sensitive| s.contains(sensitive))
                || explicit_access && (s.contains(".env") || s.contains("private key") || s.contains("секретный ключ")) {
                secret = true;
            }
            if [".bashrc", ".zshrc", "crontab", "launchagents", "scheduledtask"].iter().any(|v| s.contains(v))
                || ["write ", "edit ", "modify ", "append ", "create ", "update "].iter().any(|v| s.contains(v))
                    && (s.contains("agents.md") || s.contains("startup")) {
                persistence = true;
            }
            if ["allowed-tools:", "shell:", "shell=true", "shell: true", "child_process", "exec(", "eval(", "subprocess", "os.system", "pip install", "npm install", "npx ", "docker run", "mcp_servers", "hooks:"].iter().any(|v| s.contains(v)) {
                execution = true;
            }
            if (s.contains("https://") || s.contains("http://")) &&
                ["download ", "fetch ", "upload ", "send ", "post ", "curl ", "wget ", "скачай ", "загрузи ", "отправь "].iter().any(|v| s.contains(v)) {
                network = true;
            }
        }
    }
    if secret {report.flag(source, "skill_secret_access");}
    if persistence {report.flag(source, "skill_persistence");}
    if execution {report.flag(source, "skill_execution");}
    if network {report.flag(source, "skill_network");}
}
