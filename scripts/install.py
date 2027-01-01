"""Install a verified release binary into a new user-owned directory."""
import argparse
from pathlib import Path
import platform
import re
import subprocess
import sys

REPO = "MrMarshalRF/doc_inject_detection"
ASSETS = {
    ("Linux", "x86_64"): "doc-inject-linux-x86_64",
    ("Darwin", "arm64"): "doc-inject-macos-arm64",
    ("Windows", "amd64"): "doc-inject-windows-x86_64.exe",
}


def main():
    parser = argparse.ArgumentParser(description="Install a verified AMQIC release using GitHub CLI.")
    parser.add_argument("tag", help="Exact version tag, for example v0.2.0")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        parser.error("Use a version tag.")
    asset = ASSETS.get((platform.system(), platform.machine().lower()))
    if not asset:
        parser.error("No matching release binary. Use cargo install --path . --locked --bin doc-inject.")
    commit = subprocess.check_output(["gh", "api", f"repos/{REPO}/commits/{args.tag}", "--jq", ".sha"],
                                     text=True, timeout=30).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError
    folder = Path.home() / ".local" / "doc-inject" / args.tag
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    file = folder / asset
    subprocess.run(["gh", "release", "download", args.tag, "--repo", REPO,
                    "--pattern", asset, "--dir", str(folder)], check=True, timeout=120)
    if not file.is_file() or file.is_symlink():
        raise ValueError
    subprocess.run(["gh", "attestation", "verify", str(file), "--repo", REPO,
                    "--signer-workflow", f"{REPO}/.github/workflows/release.yml",
                    "--signer-digest", commit, "--deny-self-hosted-runners",
                    "--source-ref", f"refs/tags/{args.tag}"], check=True, timeout=120)
    if platform.system() != "Windows":
        file.chmod(0o700)
    destination = folder / ("doc-inject.exe" if platform.system() == "Windows" else "doc-inject")
    file.rename(destination)
    print(f"Installed {destination}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Installation failed. Do not use unverified downloads.")
