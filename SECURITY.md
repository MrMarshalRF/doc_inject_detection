# Security policy

This policy covers [AMQIC's free guard module for inject detection](README.md), including the Rust SDK, CLI, Docker configuration and published releases.

## Reporting a vulnerability

Report suspected vulnerabilities privately to [cyber@amqic.ai](mailto:cyber@amqic.ai?subject=Security%20report%3A%20doc_inject_detection). Use the subject **Security report: doc_inject_detection**.

Please include the following information when available.

- The affected release, commit or image digest, operating system and runtime.
- Expected behavior, observed behavior and the security impact.
- A minimal synthetic example or a redacted report that reproduces the issue.
- Whether the scan used the SDK in-process, a native CLI or the Docker profile.

Keep exploitable details and sensitive samples out of public issues. Remove secrets, personal data, private documents and keys from reports. Ask privately for a suitable transfer method if a sample cannot be safely redacted. Test only files and environments you are authorized to use.

Relevant reports include unexpected execution or network access, sandbox failures, resource exhaustion, unsafe parsing, incorrect signature coverage, missed post-signature changes and inaccurate security claims. For a missed indicator, include the expected rule and the affected part or object.

## Supported versions and disclosure

The maintained source is the `main` branch and the latest published release. Include the exact version you tested. We will coordinate disclosure with the reporter while assessing the issue and preparing a fix or mitigation. Ask before publicly identifying a reporter.

## Security boundary

The SDK runs in the calling process. Use a separate, restricted process for untrusted input. The Docker profile runs a Linux scanner with a read-only filesystem, no network or host mounts, all capabilities dropped, a non-root user, one process and resource limits. On Linux the CLI disables core dumps and applies a seccomp allowlist before reading input. The native Windows and macOS CLIs do not apply Linux seccomp.

Keep the Docker host trusted. Do not expose its socket to the scanner. Set an external time limit. Discard incomplete output after a crash, timeout or resource-limit failure. The parser may allocate memory before the scanner's own limits are reached.

Always treat extracted text, metadata, decoded strings and reports as untrusted. They may carry the same instructions as the original file. Do not pass them directly to a shell or allow an AI agent to treat them as authority to act.

The scanner detects indicators and records limitations. It can miss content or flag legitimate activity. It does not execute embedded programs, decrypt protected documents, perform OCR or establish trust in a signing certificate. See the [coverage and limitations](README.md#supported-formats) before integration.

## Release integrity

Compare each CLI binary with the SHA-256 value in the release's `SHA256SUMS` file. These checksums detect changes relative to that file. They do not authenticate its publisher. For releases produced by the signed workflow, verify the binary and GHCR image separately against the expected repository, tag, commit and workflow. See [verification steps](docs/integrations.md#release-verification). Older releases use their published checksum instructions.
