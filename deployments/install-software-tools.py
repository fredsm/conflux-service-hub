#!/usr/bin/env python3
"""Explicit root-only companion provisioning; never invoked by Core/updater."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

LIMIT = 128 * 1024 * 1024
MODES = {"conflux-install-agent": 0o755, "conflux-app-lifecycle": 0o755,
         "conflux-software-agent@.service": 0o644, "conflux-software-agent@.timer": 0o644}
ROOT = Path("/opt/conflux-software-tools")
ASSET_KEY = "software_tools"
ASSET_PREFIX = "conflux-software-tools"
LABEL = "software tools"


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("invalid input file")
        data = f.read(limit + 1)
        if not 0 < len(data) <= limit:
            raise ValueError("input exceeds bound")
        return data


def verify(bundle, key, arch):
    raw = read(bundle / "manifest.json", 1024 * 1024)
    signature = read(bundle / "manifest.sig", 64)
    if len(signature) != 64:
        raise ValueError("invalid signature size")
    # Snapshot the exact bytes verified and parsed. No archive code is executed.
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name, data in (("manifest", raw), ("signature", signature), ("key", read(key, 16384))):
            (d / name).write_bytes(data)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                        "-inkey", str(d / "key"), "-in", str(d / "manifest"),
                        "-sigfile", str(d / "signature")], check=True, stdout=subprocess.DEVNULL)
    manifest = json.loads(raw)
    version = manifest.get("version", "")
    if manifest.get("format") != 1 or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version) or len(version) > 80:
        raise ValueError("unsupported manifest")
    matches = [a for a in manifest.get(ASSET_KEY, []) if a.get("os") == "linux" and a.get("arch") == arch]
    name = f"{ASSET_PREFIX}-{version}-linux-{arch}.tar.gz"
    if len(matches) != 1 or matches[0].get("name") != name:
        raise ValueError("missing or duplicate companion")
    asset = matches[0]
    data = read(bundle / name, LIMIT)
    if len(data) != asset.get("size") or hashlib.sha256(data).hexdigest() != asset.get("sha256"):
        raise ValueError("companion integrity mismatch")
    files = {}
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
        expanded = compressed.read(LIMIT + 1)
    if len(expanded) > LIMIT:
        raise ValueError("expanded companion exceeds bound")
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for member in archive:
            if member.name not in MODES or member.name in files or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or not 0 < member.size <= LIMIT:
                raise ValueError("unexpected companion member")
            total += member.size
            if total > LIMIT:
                raise ValueError("expanded companion exceeds bound")
            with archive.extractfile(member) as stream:
                payload = stream.read(member.size + 1)
            if len(payload) != member.size:
                raise ValueError("truncated companion")
            if MODES[member.name] == 0o755:
                machine = 62 if arch == "amd64" else 183
                if len(payload) < 64 or payload[:6] != b"\x7fELF\x02\x01" or int.from_bytes(payload[18:20], "little") != machine:
                    raise ValueError("invalid companion ELF architecture")
            files[member.name] = payload
    if files.keys() != MODES.keys():
        raise ValueError("incomplete companion")
    return version, files


def protected_dir(path):
    # All ancestors must be real root-owned directories without group/other writes.
    if path.parent != path:
        protected_dir(path.parent)
    if not path.exists():
        path.mkdir(mode=0o755)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"unprotected directory: {path}")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install(version, files):
    import fcntl
    if os.geteuid() != 0:
        raise ValueError("installation requires an explicit root invocation")
    os.umask(0o077)
    releases = ROOT / "releases"
    protected_dir(releases)
    # umask intentionally creates private directories; binaries need to be
    # reachable by the isolated installer identities after publication.
    for path in (ROOT, releases):
        path.chmod(0o755)
    lock = os.open(ROOT / ".install.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        target = releases / version
        if target.exists() or target.is_symlink():
            protected_dir(target)
            if {p.name for p in target.iterdir()} != files.keys():
                raise ValueError("existing companion differs")
            for name, payload in files.items():
                path = target / name
                info = path.lstat()
                if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != MODES[name] or read(path, LIMIT) != payload:
                    raise ValueError("existing companion differs")
        else:
            temp = Path(tempfile.mkdtemp(prefix=".stage-", dir=releases))
            try:
                for name, payload in files.items():
                    with (temp / name).open("xb") as f:
                        f.write(payload)
                        os.fchmod(f.fileno(), MODES[name])
                        f.flush()
                        os.fsync(f.fileno())
                temp.chmod(0o755)
                sync_dir(temp)
                temp.rename(target)
                sync_dir(releases)
            finally:
                if temp.exists():
                    shutil.rmtree(temp)
        with tempfile.TemporaryDirectory(prefix=".switch-", dir=ROOT) as tmp:
            link = Path(tmp) / "current"
            link.symlink_to(Path("releases") / version)
            os.replace(link, ROOT / "current")
            sync_dir(ROOT)
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True, help="independently trusted release public key")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--arch", choices=["amd64", "arm64"], help="verification only; installation uses native architecture")
    args = parser.parse_args()
    native = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not args.verify_only and (args.arch or os.geteuid() != 0):
        parser.error("installation requires root and native architecture")
    arch = args.arch or native
    if arch is None:
        parser.error("unsupported architecture")
    try:
        version, files = verify(args.bundle, args.public_key, arch)
        if not args.verify_only:
            install(version, files)
        print(f"Verified {LABEL} {version} ({arch}); " + ("no installation performed" if args.verify_only else "installed, no services enabled"))
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError, TypeError, KeyError, EOFError) as exc:
        parser.exit(1, f"{LABEL} rejected: {exc}\n")


if __name__ == "__main__":
    main()
