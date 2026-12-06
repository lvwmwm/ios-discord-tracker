#!/usr/bin/env python3
"""Track the latest Discord iOS build.

Checks the App Store (via ipatool) for the latest Discord version. When it
differs from state.json, downloads the encrypted IPA, decrypts it with the
FairPlay credential (supplied via a file decoded from an Actions secret),
creates a GitHub release with both IPAs, and commits the updated state.

Security invariants:
- Apple credentials and the FairPlay credential are never read by this
  script except as file paths / subprocess arguments handed to ipatool and
  decrypt.py. They are never printed and never written into this repo.
- All downloaded/decrypted files and the credential file must live outside
  the repository checkout. Violations abort the run.
- The state commit is refused unless `git status` shows state.json as the
  only changed path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile, ZipInfo

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_ID = os.environ.get("DISCORD_BUNDLE_ID", "com.hammerandchisel.discord")
APP_ID = os.environ.get("DISCORD_APP_ID", "985746746")
SEARCH_TERM = "Discord"


def log(msg: str) -> None:
    print(msg, flush=True)


def fail(msg: str) -> "NoReturn":
    print(f"error: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(cmd, *, display=None, timeout=300, check=True, capture=True):
    """Run a command without ever logging secret-bearing arguments."""
    log(f"+ {display or cmd[0]}")
    return subprocess.run(
        cmd,
        capture_output=capture,
        text=True,
        timeout=timeout,
        check=check,
    )


def ipatool_bin() -> str:
    b = os.environ.get("IPATOOL_BIN") or shutil.which("ipatool")
    if not b:
        fail("ipatool not found (set IPATOOL_BIN or install ipatool)")
    return b


def ipatool_cmd(*args: str) -> list[str]:
    cmd = [ipatool_bin()]
    passphrase = os.environ.get("IPATOOL_KEYCHAIN_PASSPHRASE", "")
    if passphrase:
        cmd += ["--keychain-passphrase", passphrase]
    cmd += ["--non-interactive", *args]
    return cmd


def search_latest_public() -> dict | None:
    for country in ("br", "us"):
        url = f"https://itunes.apple.com/lookup?id={APP_ID}&country={country}&entity=software"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "discord-tracker"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            result = payload["results"][0]
            if result.get("bundleId") == BUNDLE_ID:
                log(f"latest version via public lookup ({country}): {result['version']}")
                return {"version": str(result["version"]), "id": result.get("trackId")}
        except Exception as exc:
            log(f"public lookup ({country}) failed: {exc}")
    return None


def search_latest() -> dict:
    public = search_latest_public()
    if public is not None:
        return public
    log("public lookup unavailable; falling back to ipatool search")
    last_err = ""
    for attempt in range(1, 7):
        log(f"searching App Store for {SEARCH_TERM} (attempt {attempt}/6)...")
        try:
            proc = subprocess.run(
                ipatool_cmd("search", SEARCH_TERM, "--limit", "5", "--format", "json"),
                capture_output=True,
                text=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            proc = None
            last_err = "search timed out after 180s"
        if proc is not None and proc.returncode == 0 and proc.stdout.strip():
            try:
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                for app in payload.get("apps", []):
                    if app.get("bundleID") == BUNDLE_ID:
                        return {"version": str(app["version"]), "id": app.get("id")}
                last_err = f"bundle {BUNDLE_ID} not in search results"
            except (ValueError, KeyError) as exc:
                last_err = f"unparsable search output: {exc}"
        elif proc is not None:
            last_err = (proc.stdout + proc.stderr).strip()[:300]
        if attempt < 6:
            delay = min(15 * (2 ** (attempt - 1)), 120)
            log(f"search attempt {attempt} failed: {last_err} (retrying in {delay}s)")
            time.sleep(delay)
        else:
            log(f"search attempt {attempt} failed: {last_err}")
    fail(f"could not determine latest version: {last_err}")


def sanitize_ipa(path: Path) -> None:
    with ZipFile(path) as zin:
        remove = [
            item.filename
            for item in zin.infolist()
            if Path(item.filename).name == "iTunesMetadata.plist"
        ]
        if not remove:
            return
        tmp = path.with_name(path.name + ".tmp")
        with ZipFile(tmp, "w") as zout:
            for item in zin.infolist():
                if item.filename in remove:
                    continue
                zi = ZipInfo(item.filename, date_time=item.date_time)
                zi.compress_type = item.compress_type
                zi.external_attr = item.external_attr
                zi.internal_attr = item.internal_attr
                zi.create_system = item.create_system
                zout.writestr(zi, zin.read(item.filename))
    tmp.replace(path)
    log(f"removed purchase-metadata entries from {path.name}: {remove}")


def download_encrypted(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, 4):
        proc = subprocess.run(
            ipatool_cmd(
                "--verbose",
                "download",
                "--bundle-identifier",
                BUNDLE_ID,
                "--purchase",
                "--output",
                str(dest),
            ),
            capture_output=True,
            text=True,
            timeout=1800,
        )
        if proc.returncode == 0 and dest.is_file() and dest.stat().st_size > 0:
            log(f"downloaded {dest.name} ({dest.stat().st_size} bytes)")
            return
        tail = (proc.stdout + proc.stderr).strip().splitlines()
        log(f"download attempt {attempt} failed: {tail[-1] if tail else 'unknown'}")
        time.sleep(20)
    fail("download failed after 3 attempts")


def ipa_versions(ipa: Path) -> tuple[str, str]:
    with ZipFile(ipa) as z:
        info_plist = next(
            n for n in z.namelist() if n.endswith(".app/Info.plist")
        )
        info = plistlib.loads(z.read(info_plist))
    return str(info["CFBundleShortVersionString"]), str(info["CFBundleVersion"])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def decrypt(encrypted: Path, decrypted: Path, credential_file: Path) -> None:
    if decrypted.exists():
        decrypted.unlink()
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "decryptor" / "decrypt.py"),
            str(encrypted),
            str(decrypted),
            "--credential",
            str(credential_file),
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    log(proc.stdout.strip())
    if proc.returncode != 0:
        fail(f"decrypt failed: {(proc.stderr or proc.stdout).strip()[:500]}")


def assert_outside_repo(path: Path, what: str) -> None:
    resolved = path.resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return
    fail(f"{what} must be outside the repository checkout: {resolved}")


def write_github_output(values: dict[str, str]) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            for k, v in values.items():
                f.write(f"{k}={v}\n")


def create_release(tag: str, title: str, notes: str, files: list[Path], work: Path) -> None:
    check = subprocess.run(
        ["gh", "release", "view", tag], capture_output=True, text=True
    )
    if check.returncode == 0:
        log(f"release {tag} already exists; skipping upload")
        return
    notes_file = work / "RELEASE_NOTES.md"
    notes_file.write_text(notes, encoding="utf-8")
    run(
        [
            "gh",
            "release",
            "create",
            tag,
            *[str(f) for f in files],
            "--title",
            title,
            "--notes-file",
            str(notes_file),
        ],
        display=f"gh release create {tag} ({len(files)} files)",
        timeout=1800,
    )


def changed_repo_paths() -> set[str]:
    """Changed paths via diff/ls-files (avoids porcelain XY parsing)."""
    changed: set[str] = set()
    for cmd in (
        ["git", "diff", "--name-only"],
        ["git", "diff", "--cached", "--name-only"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        out = subprocess.run(
            cmd, capture_output=True, text=True, cwd=REPO_ROOT
        ).stdout
        changed.update(line.strip() for line in out.splitlines() if line.strip())
    return changed


def commit_state(state: dict) -> None:
    state_path = REPO_ROOT / "state.json"
    changed = changed_repo_paths()
    unexpected = sorted(p for p in changed if p != "state.json")
    if unexpected:
        fail(
            "refusing to commit: unexpected changed paths in repo: "
            + ", ".join(unexpected)
        )
    run(["git", "add", "state.json"], display="git add state.json")
    diff = subprocess.run(
        ["git", "diff", "--cached", "--quiet"], cwd=REPO_ROOT
    )
    if diff.returncode == 0:
        log("state unchanged; nothing to commit")
        return
    run(
        ["git", "config", "user.name", "github-actions[bot]"],
        display="git config user.name",
    )
    run(
        [
            "git",
            "config",
            "user.email",
            "41898282+github-actions[bot]@users.noreply.github.com",
        ],
        display="git config user.email",
    )
    run(
        ["git", "commit", "-m", f"Track Discord {state['last_version']} (build {state['last_build']})"],
        display="git commit (state.json)",
    )
    ref = os.environ.get("TRACK_PUSH_REF") or (
        f"HEAD:{os.environ['GITHUB_REF_NAME']}"
        if os.environ.get("GITHUB_REF_NAME")
        else "HEAD:main"
    )
    run(["git", "push", "origin", ref], display=f"git push origin {ref}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check-only", action="store_true", help="only check latest version")
    ap.add_argument("--force", action="store_true", help="download/release even if unchanged")
    ap.add_argument("--no-release", action="store_true", help="skip gh release and git push (local test)")
    ap.add_argument("--credential-file", type=Path, default=None)
    ap.add_argument("--work-dir", type=Path, default=None)
    args = ap.parse_args()

    state_path = REPO_ROOT / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))

    latest = search_latest()
    version = latest["version"]
    log(f"latest App Store version: {version} (state: {state.get('last_version')})")

    if args.check_only:
        changed = args.force or state.get("last_version") != version
        log(f"check-only: new version available={changed}")
        write_github_output({"new_build": str(changed).lower(), "version": version})
        return 0

    if not args.force and state.get("last_version") == version:
        log("no new version; nothing to do")
        write_github_output({"new_build": "false", "version": version})
        return 0

    if not args.credential_file or not args.credential_file.is_file():
        fail("--credential-file is required and must exist (decoded from a CI secret)")
    assert_outside_repo(args.credential_file, "credential file")

    work = (args.work_dir or Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "discord-track").resolve()
    assert_outside_repo(work, "work directory")
    work.mkdir(parents=True, exist_ok=True)
    encrypted = work / "Discord-encrypted.ipa"
    decrypted = work / "Discord-decrypted.ipa"
    assert_outside_repo(encrypted, "encrypted IPA")
    assert_outside_repo(decrypted, "decrypted IPA")

    download_encrypted(encrypted)
    sanitize_ipa(encrypted)
    ipa_version, build = ipa_versions(encrypted)
    log(f"downloaded IPA: version={ipa_version} build={build}")
    if not args.force and state.get("last_build") == build and state.get("last_version") == ipa_version:
        log("this build is already tracked; skipping decrypt/release")
        write_github_output({"new_build": "false", "version": ipa_version, "build": build})
        return 0

    decrypt(encrypted, decrypted, args.credential_file)
    sanitize_ipa(decrypted)

    enc_sha = sha256_file(encrypted)
    dec_sha = sha256_file(decrypted)
    tag = f"discord-v{ipa_version}-b{build}"
    title = f"Discord {ipa_version} (build {build})"
    notes = (
        f"Discord iOS {ipa_version} (build {build}), downloaded with ipatool "
        f"and decrypted with the FairPlay credential.\n\n"
        f"- `{encrypted.name}` sha256 `{enc_sha}`\n"
        f"- `{decrypted.name}` sha256 `{dec_sha}`\n"
    )
    if not args.no_release:
        create_release(tag, title, notes, [encrypted, decrypted], work)
    else:
        log("no-release mode: skipping gh release and git push")

    state.update(
        {
            "last_version": ipa_version,
            "last_build": build,
            "last_release_tag": tag,
            "encrypted_sha256": enc_sha,
            "decrypted_sha256": dec_sha,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    if not args.no_release:
        commit_state(state)

    write_github_output(
        {
            "new_build": "true",
            "version": ipa_version,
            "build": build,
            "tag": tag,
        }
    )
    log(f"done: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
