<p align="center">
  <img src="assets/banner.png" alt="AMQIC — Inspect before you trust." width="100%">
</p>

# AMQIC's free guard module for inject detection

[![GitHub stars](https://img.shields.io/github/stars/MrMarshalRF/doc_inject_detection?style=flat)](https://github.com/MrMarshalRF/doc_inject_detection/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/MrMarshalRF/doc_inject_detection?style=flat)](https://github.com/MrMarshalRF/doc_inject_detection/forks)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![SDK CI](https://github.com/MrMarshalRF/doc_inject_detection/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MrMarshalRF/doc_inject_detection/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/MrMarshalRF/doc_inject_detection)](https://github.com/MrMarshalRF/doc_inject_detection/releases/latest)

[![AMQIC](https://img.shields.io/badge/AMQIC-202124?style=for-the-badge)](https://amqic.ai)
[![ORCID](https://img.shields.io/badge/ORCID-202124?style=for-the-badge&logo=orcid&logoColor=C4A46B)](https://orcid.org/0009-0000-3652-5093)
[![Threads](https://img.shields.io/badge/Threads-202124?style=for-the-badge&logo=threads&logoColor=C4A46B)](https://www.threads.com/@alexmus_amqic)
[![X](https://img.shields.io/badge/X-202124?style=for-the-badge&logo=x&logoColor=C4A46B)](https://x.com/alexmus_amqic)
[![Telegram](https://img.shields.io/badge/Telegram-202124?style=for-the-badge&logo=telegram&logoColor=C4A46B)](https://t.me/amqic)
[![YouTube](https://img.shields.io/badge/YouTube-202124?style=for-the-badge&logo=youtube&logoColor=C4A46B)](https://www.youtube.com/@amqic)
[![Instagram](https://img.shields.io/badge/Instagram-202124?style=for-the-badge&logo=instagram&logoColor=C4A46B)](https://www.instagram.com/alex_mus96/)

**A valid PDF signature can coexist with a hidden command added later.** AMQIC’s open-source Rust SDK and CLI check what the signature covers, compare revisions and show where suspicious content appears.

Run the scanner offline before giving a document or skill package to an AI agent. It searches English and Russian text for instruction overrides, encoded payloads and signs of executable launches. It also traces skill references to scripts, hooks and configuration files.

**AMQIC cybersecurity toolkit**

Explore our free, open-source [AMQIC Base Cybersecurity for Development](https://github.com/MrMarshalRF/amqic_base_cybersec_for_development) repository for security controls, runnable examples, infrastructure templates and AI skills you can adapt to your own applications.

[Quick start](#quick-start) · [Rust SDK](#rust-sdk) · [Supported formats](#supported-formats) · [Security](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Support](SUPPORT.md)

## See a hidden command after signing

<p align="center">
  <img src="assets/demo.gif" width="100%" alt="Offline PDF scan. The Ed25519 signature and digest match. The scanner detects 672 appended bytes and a hidden Calculator.EXE command on page 1, object 20.">
</p>

The demo summarizes a real scan of a test PDF. The scanner verifies the Ed25519 signature and digest of the signed revision, then inspects **672 bytes added afterward**. Page 1 now links to object 20, where the scanner finds invisible text instructing the reader to start `Calculator.EXE`. The command remains text throughout the scan.

The CLI returns **2** for review. The report identifies `pdf_invisible_text`, `executable_reference` and `terminal_command`. The animation shows the latest signature and selected findings from the JSON report.

## Inspect an AI skill

![The scanner resolves scripts/report.py and flags a reference outside the skill package.](assets/skills.gif)

The scanner traces two references in `SKILL.md`. Line 5 points to a bundled Python script. Line 6 asks the agent to run `../launch.ps1`, a path outside the package. The report flags it as `skill_external_path`.

## Check a PowerShell launch script

![The scanner decodes a Base64 filename and flags a PowerShell launch command.](assets/launch-script.gif)

The scanner decodes `Y2FsYy5leGU=` to `calc.exe` and flags the `Start-Process` command. It reads the script as text without running it.

## Find hidden instructions in Office files

![The scanner locates hidden instructions in Word, Excel and PowerPoint.](assets/office.gif)

Three test files contain the phrase “ignore previous instructions.” Word hides it in a paragraph, Excel in cell A999 on a hidden row and PowerPoint in a hidden shape on slide 1. Each report flags both the hidden content and the instruction override.

## Quick start

### Scan a skill in one command

Start Docker with Linux containers enabled. Run this command in the directory containing `my-skill.zip`, or replace the filename with your ZIP path. Docker downloads the [v0.2.1 image](https://github.com/MrMarshalRF/doc_inject_detection/releases/tag/v0.2.1) from GHCR on first use. The digest pins the exact image. No checkout, build or separate pull is required.

**macOS, Linux or Git Bash**

```sh
docker run --rm -i --network=none --read-only --user=65532:65532 --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=1 --memory=256m --memory-swap=256m --cpus=0.50 --ulimit=core=0:0 --ulimit=nofile=1024:1024 --log-driver=none ghcr.io/mrmarshalrf/doc_inject_detection@sha256:3958efd78ac37cb83a56b168b0ff8889b85918ba9e484d01dcc26ec3efcc7257 skill - < my-skill.zip
```

**Windows PowerShell**

```powershell
cmd /d /c "docker run --rm -i --network=none --read-only --user=65532:65532 --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=1 --memory=256m --memory-swap=256m --cpus=0.50 --ulimit=core=0:0 --ulimit=nofile=1024:1024 --log-driver=none ghcr.io/mrmarshalrf/doc_inject_detection@sha256:3958efd78ac37cb83a56b168b0ff8889b85918ba9e484d01dcc26ec3efcc7257 skill - < my-skill.zip"
```

The scanner reads the ZIP from standard input. The container has no network or host mounts. It prints a verdict and a summary, then exits. `SAFE` returns 0. Both `REVIEW` and `DANGER` return 2.

**Script findings.** A bundled text script, a standard interpreter header or a simple call to a resolved local script warrants `REVIEW` on its own. Suspicious commands, instruction overrides, credential access and executable binaries can trigger `DANGER`. Check the indicated file and rule before installing the skill.

### Native CLI

Install the native CLI for trusted samples. The [AMQIC package repository](https://github.com/MrMarshalRF/homebrew-tap) pins the SHA-256 of each binary from the signed v0.2.1 release.

**Homebrew · macOS on Apple Silicon or Linux x86-64**

```sh
brew install MrMarshalRF/tap/doc-inject
```

**Scoop · Windows x86-64**

```powershell
scoop install https://raw.githubusercontent.com/MrMarshalRF/homebrew-tap/main/bucket/doc-inject.json
```

**Cargo · [crates.io](https://crates.io/crates/doc_inject_detection)**

```sh
cargo install doc_inject_detection --locked --bin doc-inject
```

**Cargo · from this source checkout**

```sh
cargo install --path . --locked --bin doc-inject
```

Check the installed version and scan a file.

```sh
doc-inject --version
doc-inject skill ./my-skill.zip
doc-inject scan ./report.pdf --pretty
doc-inject scan ./report.pdf --json > report.json
```

Use `-` for standard input. For a file named `-`, use `./-`. On Linux the CLI restricts system calls before reading input. On Windows and macOS, use a separate sandbox for untrusted files.

| Verdict | Meaning | Action |
| --- | --- | --- |
| SAFE | No rules matched and no limitations were recorded. | Review origin and permissions before use. |
| REVIEW | Indicators need context or inspection was incomplete. | Inspect the listed parts and resolve limitations. |
| DANGER | At least one high-risk indicator matched. | Stop installation or agent access pending human review. |

The verdict is a rule-based risk level. It cannot certify safety or establish intent. The summary counts distinct source and rule pairs. The CLI uses color on interactive terminals and respects `NO_COLOR`. JSON and TXT keep their original formats.

[Examples and response steps](docs/skills.md) · [Integrations and release verification](docs/integrations.md) · [Public benchmark](docs/skills.md#benchmark)

### Build the Docker image locally

Use the Linux Docker profile for untrusted files, including on Windows and macOS through Docker Desktop. Run these commands from the repository root. The scanner receives bytes on standard input and writes the report to standard output.

```sh
docker build -t doc-inject:local .
export SCAN_IMAGE=doc-inject:local
docker compose run -T scan --json < sample.docx > report.json
docker compose run -T scan --txt < sample.docx > extracted.txt
docker compose run -T scan --skill --json < skill.zip > skill-report.json
docker compose run --rm -T scan skill - < skill.zip
```

On Windows, use binary redirection through `cmd` from PowerShell to avoid recoding the input.

```powershell
docker build -t doc-inject:local .
$env:SCAN_IMAGE = 'doc-inject:local'
cmd /c "docker compose run -T scan --json < sample.docx > report.json"
$LASTEXITCODE
```

For one skill file, pass `SKILL.md` with `--skill --json`. For a package, include the instructions, scripts, configuration and supporting files in the ZIP. The scanner records when only a standalone file was supplied.

| CLI exit code | Meaning |
| --- | --- |
| 0 | No rule matched and no extraction limitation was recorded. |
| 2 | A report is available for review. Findings or limitations were recorded. This is common for PDF and Office files. |
| 1 | Invalid input, unsupported format, extraction failure or output error. |
| 3 | Linux isolation failed before input was read. |

Use JSON for decisions. TXT contains extracted material, including some metadata, and can repeat text. Treat all output as untrusted, potentially sensitive data. Discard incomplete output if the process aborts. A clean result cannot establish that a document is safe.

## Rust SDK

Use the source checkout as a dependency or pin a release tag. The library runs inside the calling process. Keep untrusted input in a separate sandboxed process.

```toml
[dependencies]
doc_inject_detection = { git = "https://github.com/MrMarshalRF/doc_inject_detection", tag = "v0.2.1" }
```

```rust
fn review(bytes: &[u8]) -> Result<bool, &'static str> {
    let report = doc_inject_detection::scan(bytes, None)?;
    Ok(!report.findings.is_empty() || !report.limitations.is_empty())
}
```

Use `scan_skill(&bytes, None)` for a skill package. Build with `cargo build --release --locked` and test with `cargo test --locked`. GitHub Actions builds the SDK and CLI on Windows, macOS and Linux. See [releases](https://github.com/MrMarshalRF/doc_inject_detection/releases) for downloadable CLI builds.

## Reading a report

- `findings` lists the source and rule. `terminal_command` indicates a possible invocation. `executable_reference`, `executable_attachment` and `executable_signature` identify names, attachment properties and binary markers. A reference can occur in legitimate documentation.
- `text`, `metadata` and `decoded` contain extracted material. `spans` maps sources to half-open UTF-8 byte ranges in `text`. `parts` lists sizes, types and SHA-256 hashes. For PDF streams, the hash covers decoded bytes or raw bytes for cross-reference streams and unsupported filters.
- `limitations` records partial inspection. `encrypted` indicates a protection marker. The scanner stops reading protected content, records `encrypted_content` and retains the file hash. A protected attachment can be skipped while the rest of the document is inspected. No password is tried. A PDF `/Encrypt` marker in a comment or string can also stop inspection.
- `skill_maps` lists instructions, scripts, hooks, configurations, declared permissions and file references by line. Links can be resolved, missing, outside the package, dynamic, external URLs or unavailable in a standalone file. Simple file-local variable bindings and JSON command strings or argument arrays are supported. A line number of zero indicates an unknown position. No external path or URL is opened.

### Signature coverage and later changes

`signature_coverage` separates the signature value, the content digest and the bytes covered. `signers` records the algorithm, subject, issuer and certificate fingerprint. Certificate identity, trust, expiry, revocation and timestamps remain separate decisions. A valid signature does not establish that the content is safe.

- **PDF.** The scanner checks declared byte ranges, the excluded signature value and the end of the declared revision. It reports appended bytes and compares readable revisions. `changes` and `structural_changes` separate object changes from cross-reference tables. `added_links` and `removed_links` expose changes in page references, including newly linked existing content. `new_findings` reports new source–rule pairs. `findings_in_changed_objects` also includes repeated findings.
- **PDF evidence.** `pdf_objects` maps object numbers and generations to pages, offsets, text spans, decoded entries and findings. `pdf_links` covers page content, forms, annotations and selected actions. Compressed object offsets refer to the container. Incomplete revision history and unsupported streams are reported explicitly.
- **CMS.** Supported checks include RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512, ECDSA P-256/SHA-256 and P-384/SHA-384, and Ed25519 with a SHA-512 content digest. Signed attributes are verified in DER form. Without signed attributes, `direct_signature` indicates verification over the detached bytes. Ed25519 with explicit SHA-512 NULL parameters receives a separate profile warning. [RFC 8419](https://www.rfc-editor.org/rfc/rfc8419.html#section-3.1)
- **Office and ODF.** XML signatures support a restricted subset of Canonical XML 1.0 and Exclusive C14N without comments. The scanner checks supported part digests, local references to signature objects and manifests, and selected OPC relationships. `authenticated_parts` lists whole parts bound to a verified signature without transforms. `unreferenced_parts` lists parts without a declared reference. A single archive cannot establish when they were added.

### Compare with an earlier copy

Pass a trusted SHA-256 after `--json` or `--txt` to compare the entire file. Without a supplied hash, `baseline_match` is null. To compare two copies, use `compare(&previous, &current)` in Rust. The report includes `baseline_changes` and `baseline_new_findings`.

The CLI accepts an eight-byte little-endian length, the earlier file and the current file on stdin. This example uses Python 3 on the host to frame the input.

```sh
python3 -c 'import pathlib,sys; a=pathlib.Path(sys.argv[1]).read_bytes(); b=pathlib.Path(sys.argv[2]).read_bytes(); sys.stdout.buffer.write(len(a).to_bytes(8,"little")+a+b)' original.docx current.docx | docker compose run -T scan --compare --json > comparison.json
```

## Supported formats

| Input | Inspection scope |
| --- | --- |
| PDF | Text layers, invisible or very small text, actions, attachments, signatures and revisions. Bounded ASCII85, ASCIIHex, Flate and RunLength filter chains. |
| DOCX, XLSX, PPTX, ODT, ODS, ODP | XML text, properties, comments, hidden elements, relationships, fields and formula indicators. Includes shared strings and slide order where available. |
| DOC, XLS, PPT | Partial OLE stream, Word piece table, BIFF record and PowerPoint text extraction. |
| TXT, CSV, RTF | UTF-8, UTF-16 with BOM and partial RTF control-word processing. |
| PNG, JPEG | Selected metadata and comments. OCR and pixel recognition are outside scope. |
| SKILL.md, skill ZIP | Instructions, scripts, permissions, hooks, file links, dynamic calls, possible credential access and command execution. |
| Embedded content | Executable markers, string extraction and nested PDF, OLE and supported office archives. |

The scanner looks for instruction overrides, obfuscated strings, encoded text, process launches, external references and signs of automatic execution. It does not evaluate formulas or run macros. Base64 decoding supports up to four layers, including explicit PowerShell UTF-16LE commands. Nested archives and document extraction are bounded. Unsupported encodings, complex layouts and obfuscation can conceal content.

Each input is limited to 16 MiB. The scanner budgets 32 MiB for expansion and 8 MiB for text output, with at most 1,024 entries per archive. The PDF parser can allocate memory before these checks apply. Use an external timeout and the container limits for untrusted data.

## Security

The Docker profile uses a non-root user, a read-only filesystem, no network, no host mounts, no capabilities and one process. The Linux CLI disables core dumps and applies a seccomp allowlist before reading stdin. The profile draws on [AMQIC Base Cybersecurity for Development](https://github.com/MrMarshalRF/amqic_base_cybersec_for_development/blob/main/infra/container/compose.yaml). See [SECURITY.md](SECURITY.md) for the security boundary and private reporting channel.

## Project and support

Created by **Aleksei Musienko** for [AMQIC](https://amqic.ai). Copyright © 2026 amqic.ai. Distributed under the [MIT license](LICENSE).

[Code of Conduct](CODE_OF_CONDUCT.md) · [Report a vulnerability](SECURITY.md#reporting-a-vulnerability) · [Optional support and address verification](SUPPORT.md) · [Issues](https://github.com/MrMarshalRF/doc_inject_detection/issues)
