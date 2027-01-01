# Integrations

Use a trusted checkout of the scanner and a reviewed image. The host-side helpers require Python 3.10+, Docker and a local image. They accept an image ID or a pinned GHCR digest, never a mutable tag. The scanner receives bytes over stdin without mounts or network access.

```sh
docker build -t doc-inject:local .
export SCAN_IMAGE=$(docker image inspect doc-inject:local --format '{{.Id}}')
python3 -B scripts/guard.py skill < skill.zip
python3 -B scripts/guard.py staged
```

## GitHub Action and pre-commit

See the [complete pull request workflow](marketplace.md#check-ai-skills-in-pull-requests) for a runnable example pinned to the signed v0.2.1 release.

The gate reads tracked skill packages from the Git index. It includes files under each directory containing SKILL.md. A root-level SKILL.md includes the entire index. Symlinks, submodules, oversized packages and unresolved merges fail the check. Review and danger both return 2. The gate prints a count, including zero when there are no packages.

For GitHub Actions, check out the target with read-only permissions. Pull a previously verified digest from a trusted configuration, then run the composite action pinned to a reviewed commit. Keep the action and digest outside the pull request's control.

```yaml
- uses: actions/checkout@v4
  with:
    persist-credentials: false
- run: docker pull "$SCAN_IMAGE"
  env:
    SCAN_IMAGE: ${{ vars.AMQIC_IMAGE_DIGEST }}
- uses: MrMarshalRF/doc_inject_detection@REVIEWED_COMMIT_SHA
  with:
    image: ${{ vars.AMQIC_IMAGE_DIGEST }}
```

For pre-commit, set SCAN_IMAGE in the environment that launches Git and add this entry to the configuration. Replace the placeholder with a reviewed commit.

```yaml
repos:
  - repo: https://github.com/MrMarshalRF/doc_inject_detection
    rev: REVIEWED_COMMIT_SHA
    hooks:
      - id: doc-inject-skills
```

Run `pre-commit install`. The hook scans staged packages even if only a script changed. It does not include ignored or untracked files.

## MCP clients

Configure a local stdio server in a compatible client such as Claude Code, Cursor or Continue. Use an absolute path to the trusted script and a verified image ID.

```json
{
  "mcpServers": {
    "doc-inject": {
      "command": "python3",
      "args": ["-B", "/trusted/doc_inject_detection/scripts/mcp_server.py"],
      "env": {"SCAN_IMAGE": "sha256:REPLACE_WITH_IMAGE_ID"}
    }
  }
}
```

The sole tool, `scan_untrusted_bytes`, accepts `kind` (skill or document) and `data_base64`. It does not accept paths or URLs. Keep approval with the user. A client may send the input to its model provider, so use the local CLI directly for confidential files. For Aider, run the CLI before adding files or use the Git hook.

## Registry downloads

This separate host command makes an explicit HTTPS request. The scanner remains offline. Obtain the archive digest independently. The command refuses redirects and archives over 16 MiB. It does not install skills.

```sh
python3 scripts/registry.py SLUG VERSION --sha256 ARCHIVE_SHA256
python3 scripts/registry.py https://skills.sh/OWNER/REPO/SKILL COMMIT_SHA --sha256 ARCHIVE_SHA256
```

The first form requests a ClawHub version such as 1.2.3. The second downloads a GitHub snapshot at a full 40-character commit and checks the whole repository. The requested skill must have a unique matching directory containing SKILL.md. A result applies to the supplied archive, not a live listing.

## Release verification

Run `release.yml` against a stable tag after its SDK CI succeeds. The workflow checks the tag against Cargo.toml and the successful push run for that exact commit. After the signed GitHub release is public, the `publish-crate` job uses the `crates-io` environment and Trusted Publishing to publish the crate. GitHub issues a short-lived identity for the job. The registry action revokes its temporary credential on completion.

Use the following check on `main` to test publisher authentication without uploading a package.

```sh
gh workflow run release.yml --ref main -f check_publisher=true
```

If publishing fails, inspect the registry first. If the version is absent, rerun the failed job on the same release run. If the version exists, verify its checksum and ownership before taking further action.

The [AMQIC tap](https://github.com/MrMarshalRF/homebrew-tap) checks for a new stable release twice an hour. It verifies the three binary attestations and checksums before updating Homebrew and Scoop in one commit and dispatching installation tests. GitHub may delay scheduled runs. The tap's `sync.yml` also supports a manual check with `check_only=true`.

The manually dispatched release workflow requires a matching version tag. It builds and tests binaries for Linux x86-64, macOS arm64 and Windows x86-64. It publishes a Linux image and verifies GitHub build attestations before creating the release. The workflow uses GitHub's Sigstore-backed provenance. Its presence in source does not establish that any given release was signed.

For a release produced by this workflow, use a current GitHub CLI with access to the repository. Replace the example values with the reviewed tag and full commit.

```sh
set -eu
repo=MrMarshalRF/doc_inject_detection
tag=v0.2.1
commit=REVIEWED_COMMIT_SHA
gh release download "$tag" --repo "$repo" --pattern IMAGE.txt --pattern doc-inject-linux-x86_64
verify() {
  gh attestation verify "$1" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" --signer-digest "$commit" --deny-self-hosted-runners
}
verify doc-inject-linux-x86_64
image=$(cat IMAGE.txt)
[[ "$image" =~ ^ghcr\.io/mrmarshalrf/doc_inject_detection@sha256:[0-9a-f]{64}$ ]]
verify "oci://$image"
docker pull "$image"
export SCAN_IMAGE="$image"
```

Stop on any verification failure. For a binary-only installation, run `python3 scripts/install.py v0.2.1` once a signed release exists. The installer checks the live tag and workflow identity, then prints the absolute path of the verified executable. Invoke that path directly. Installation uses a fresh version directory and does not change PATH or overwrite an existing installation.
