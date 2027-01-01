# AMQIC skill inspection

**Scan AI agent skills for prompt injection before merging a pull request.**

AMQIC skill inspection is a free, open-source GitHub Action powered by `doc-inject`. It scans tracked `SKILL.md` packages along with bundled scripts, hooks and configuration. It flags instruction overrides, suspicious launch commands, encoded content and possible credential access.

The scanner runs in a read-only Docker container with no network access or host mounts. GitHub logs show each package's verdict and a summary. `REVIEW` and `DANGER` fail the check so a maintainer can inspect the package. `SAFE` means the scanner recorded no findings or limitations.

## Check AI skills in pull requests

Save this example as `.github/workflows/check-ai-skills.yml`. It uses the default `pull_request` checkout, which scans the proposed merge result. The job reads tracked files from the Git index and never runs scripts from a skill package.

```yaml
name: Check AI skills

on: pull_request

permissions:
  contents: read

jobs:
  scan-skills:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      SCAN_IMAGE: ghcr.io/mrmarshalrf/doc_inject_detection@sha256:3958efd78ac37cb83a56b168b0ff8889b85918ba9e484d01dcc26ec3efcc7257
    steps:
      - name: Check out the proposed merge
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Pull the pinned scanner
        run: docker pull "$SCAN_IMAGE"
      - name: Inspect skill packages
        uses: MrMarshalRF/doc_inject_detection@ac7a31f1645449791ce76dd7238c833a170b8375 # v0.2.1
        with:
          image: ${{ env.SCAN_IMAGE }}
```

The pull step downloads the image before the scanner starts. The scan itself runs offline. The example uses the public [signed v0.2.1 release](https://github.com/MrMarshalRF/doc_inject_detection/releases/tag/v0.2.1) and requires no repository secrets.

Keep workflow changes subject to maintainer review. Use the `scan-skills` check as a required status check if it should gate merging. Both verdicts that require review and scanner errors fail the job. A repository with no tracked `SKILL.md` files reports zero packages. If the check flags a package, use the [isolated CLI](../README.md#scan-a-skill-in-one-command) to get file-level findings.
