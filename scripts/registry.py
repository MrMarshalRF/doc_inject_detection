"""Explicit, bounded registry download on the host. The scanner stays offline."""
import argparse
import hashlib
import io
import subprocess
import zipfile
import re
import sys
import urllib.error
import urllib.request

from guard import MAX_INPUT, check


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def source_url(source, revision):
    slug = r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}"
    if re.fullmatch(slug, source):
        if not re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}", revision):
            raise ValueError("Expected a ClawHub version.")
        return f"https://clawhub.ai/api/v1/download?slug={source}&version={revision}"
    match = re.fullmatch(rf"https://(?:www\.)?skills\.sh/({slug})/({slug})/({slug})/?", source)
    if not match or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Expected a skills.sh URL and full GitHub commit.")
    owner, repo, _ = match.groups()
    return f"https://codeload.github.com/{owner}/{repo}/zip/{revision}"


def fetch(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "AMQIC-doc-inject/0.2.0"})
    with opener.open(request, timeout=15) as response:
        if response.status != 200:
            raise ValueError("Download unavailable.")
        data = response.read(MAX_INPUT + 1)
    if not data.startswith(b"PK\x03\x04") or len(data) > MAX_INPUT:
        raise ValueError("Expected a bounded ZIP archive.")
    return data


def main():
    parser = argparse.ArgumentParser(description="Fetch a pinned package and inspect its ZIP in Docker.")
    parser.add_argument("source", help="ClawHub slug or skills.sh URL")
    parser.add_argument("revision", help="ClawHub version or full GitHub commit")
    parser.add_argument("--sha256", required=True, help="Expected SHA-256 of the downloaded archive")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{64}", args.sha256):
        raise ValueError("Invalid digest.")
    url = source_url(args.source, args.revision)
    if url.startswith("https://codeload.github.com/"):
        print("Inspecting the entire GitHub snapshot, including all skills it contains.", file=sys.stderr)
    data = fetch(url)
    if hashlib.sha256(data).hexdigest() != args.sha256:
        raise ValueError("Archive digest mismatch.")
    code, result = check(data)
    if url.startswith("https://codeload.github.com/"):
        # The isolated scanner already validated the ZIP. Read names only, never extract.
        slug = args.source.rstrip("/").rsplit("/", 1)[1]
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            targets = [name for name in archive.namelist() if name.endswith("/" + slug + "/SKILL.md")]
        if len(targets) != 1:
            raise ValueError("The requested skill path is missing or ambiguous.")
    print(result, end="")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
        sys.exit("Registry scan failed. Check the source, version, digest and Docker image.")
