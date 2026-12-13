#!/usr/bin/env python3
"""Package the Popcorn Go source tree into a deterministic .tar.gz and .sha256 manifest."""

import argparse
import gzip
import hashlib
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
INCLUDE_FILES = (
    "CONTRIBUTING.md",
    "LICENSE",
    "SECURITY.md",
    "README.md",
    "e2e_test.go",
    "go.mod",
    "go.sum",
)
INCLUDE_DIRS = (
    "cmd",
    "internal",
    "popcorn-kernels",
    "skills",
    "packaging",
    "scripts",
)
SKIP_NAMES = {".DS_Store", ".git", "__pycache__"}


def iter_source_files(root: Path):
    """Yield (source_path, archive_rel_path) pairs in deterministic sorted order."""
    # Never ship untracked files from a working checkout.
    tracked = None
    if (root / ".git").exists():
        tracked = set(subprocess.check_output(
            ["git", "ls-files", "-z"], cwd=root, text=True
        ).split("\0"))

    def include(p):
        if p.is_symlink():
            raise ValueError(f"Refusing to package symbolic link: {p}")
        return p.is_file() and (tracked is None or p.relative_to(root).as_posix() in tracked)

    candidates = []
    for name in INCLUDE_FILES:
        p = root / name
        if include(p):
            candidates.append((p, f"popcorn/{name}"))
    for dirname in INCLUDE_DIRS:
        base = root / dirname
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not include(p):
                continue
            if any(part in SKIP_NAMES or part.startswith(".") for part in p.relative_to(root).parts):
                continue
            candidates.append((p, f"popcorn/{p.relative_to(root).as_posix()}"))
    candidates.sort(key=lambda item: item[1])
    return candidates


def package_source(root: Path, out_path: Path) -> str:
    """Write a reproducible gzipped tar archive and sidecar .sha256 file."""
    out_path = out_path.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")

    with open(tmp_path, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tf:
                for src, arcname in iter_source_files(root):
                    info = tf.gettarinfo(str(src), arcname=arcname)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    info.mode = 0o755 if (info.mode & 0o111) else 0o644
                    with open(src, "rb") as f:
                        tf.addfile(info, f)

    tmp_path.replace(out_path)
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    sha_path = Path(str(out_path) + ".sha256")
    sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Output .tar.gz path")
    args = parser.parse_args()
    digest = package_source(ROOT, args.output)
    print(f"Packaged {args.output} (sha256: {digest})")


if __name__ == "__main__":
    main()
