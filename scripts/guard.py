"""Scan staged skills or supplied bytes using a locally reviewed Docker image."""
import argparse
import io
import os
import re
import subprocess
import sys
import uuid
import zipfile

MAX_INPUT = 16 * 1024 * 1024
IMAGE = re.compile(r"(?:sha256:|ghcr\.io/mrmarshalrf/doc_inject_detection@sha256:)[a-f0-9]{64}")


def check(data, skill=True):
    image = os.environ.get("SCAN_IMAGE", "")
    if not IMAGE.fullmatch(image):
        raise ValueError("Set SCAN_IMAGE to a reviewed image ID or pinned GHCR digest.")
    if not data or len(data) > MAX_INPUT:
        raise ValueError("Invalid input size.")
    name = "doc-inject-" + uuid.uuid4().hex
    cmd = [
        "docker", "run", "--rm", "--pull=never", "-i", "--name", name,
        "--network=none", "--user=65532:65532", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--pids-limit=1", "--memory=256m",
        "--memory-swap=256m", "--cpus=0.50", "--ulimit=core=0:0",
        "--ulimit=nofile=1024:1024", "--log-driver=none", image,
        "skill" if skill else "scan", "-", "--pretty",
    ]
    try:
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=45)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "stop", "--time", "1", name], capture_output=True, timeout=10)
        raise ValueError("Scanner timed out.") from None
    if result.returncode not in (0, 2):
        raise ValueError("Scan failed. Check the input and local Docker image.")
    output = result.stdout.decode("ascii")
    if not output.startswith(("SAFE | ", "REVIEW | ", "DANGER | ")) or "\x1b" in output:
        raise ValueError("Invalid scanner output.")
    summary = re.search(r"\nSummary: ([0-9]+) high, ([0-9]+) review, ([0-9]+) limitations\.\n\Z", output)
    if not summary:
        raise ValueError("Truncated scanner output.")
    high, review, limits = map(int, summary.groups())
    verdict = "DANGER" if high else "REVIEW" if review or limits else "SAFE"
    if not output.startswith(verdict + " | ") or (verdict == "SAFE") != (result.returncode == 0):
        raise ValueError("Inconsistent scanner status.")
    return result.returncode, output


def git(*args):
    return subprocess.run(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-lazy-fetch", "--no-replace-objects", *args], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=20,
    ).stdout


def staged():
    files = {}
    for row in git("ls-files", "--stage", "--full-name", "-z", "--", ":/").split(b"\0"):
        if not row:
            continue
        header, path = row.split(b"\t", 1)
        mode, oid, stage = header.split()
        if stage != b"0" or not re.fullmatch(rb"[a-f0-9]{40}|[a-f0-9]{64}", oid):
            raise ValueError("Unmerged or invalid index.")
        files[path] = (mode, oid.decode("ascii"))
    roots = {path[:-len(b"SKILL.md")] for path in files
             if path.rsplit(b"/", 1)[-1].lower() == b"skill.md"}
    if len(roots) > 64:
        raise ValueError("Too many skill packages.")
    roots = sorted(root for root in roots if not any(root.startswith(other) for other in roots - {root}))
    for root in roots:
        members = [(path, info) for path, info in files.items() if path.startswith(root)]
        if len(members) > 1024:
            raise ValueError("Too many files in a skill package.")
        total = 0
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
            for path, (mode, oid) in members:
                if mode not in (b"100644", b"100755"):
                    raise ValueError("Symlinks and submodules are not supported in skill packages.")
                total += int(git("cat-file", "-s", oid))
                if total > MAX_INPUT:
                    raise ValueError("Skill package exceeds the size limit.")
                member = zipfile.ZipInfo(path[len(root):].decode("utf-8"))
                member.external_attr = int(mode, 8) << 16
                archive.writestr(member, git("cat-file", "blob", oid))
        yield buffer.getvalue()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["staged", "skill", "scan"])
    args = parser.parse_args()
    packages = staged() if args.mode == "staged" else [sys.stdin.buffer.read(MAX_INPUT + 1)]
    count = failures = 0
    for package in packages:
        count += 1
        code, output = check(package, args.mode != "scan")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"Package {count}: {output.split(' | ', 1)[0]}")
        else:
            print(output, end="")
        failures += int(code != 0)
    if args.mode == "staged":
        print(f"Skill packages: {count}. Review required: {failures}.")
    return 2 if failures else 0


def entrypoint():
    try:
        return main()
    except (ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile):
        sys.exit("Scan failed. Check input, Git index and the pinned Docker image.")

if __name__ == "__main__":
    sys.exit(entrypoint())
