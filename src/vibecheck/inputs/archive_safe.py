"""
Safe archive extraction.

An archive is attacker-controlled input. Three classic ways it bites:

  * **Path traversal** -- ``../../../../etc/cron.d/x``. Python 3.12+ ships
    ``filter="data"`` for tar which handles this, but we validate ourselves so
    the behaviour is identical on zip and tar and on older runtimes.
  * **Symlinks** -- a link to ``/etc/passwd`` turns a later read into an
    arbitrary file read. We reject links outright rather than try to resolve
    them safely.
  * **Zip bombs** -- 50 MB per file, 500 MB total, 20k files, checked against
    the declared size *and* the bytes actually written, because the declared
    size is also attacker-controlled.
"""

from __future__ import annotations

import os
import shutil
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 500 * 1024 * 1024
MAX_ENTRIES = 20_000
CHUNK = 64 * 1024


class UnsafeArchive(RuntimeError):
    """The archive tried something it should not have."""


@dataclass
class ExtractResult:
    root: Path
    files: int = 0
    bytes_written: int = 0
    skipped: list[str] = field(default_factory=list)


def _check_member_name(name: str) -> str:
    """Normalise and reject anything that escapes the extraction root."""
    if not name or name in (".", "./"):
        raise UnsafeArchive("empty member name")
    if name.startswith("/") or name.startswith("\\"):
        raise UnsafeArchive(f"absolute path in archive: {name!r}")
    if os.path.isabs(name) or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive(f"absolute or drive path in archive: {name!r}")
    normalised = os.path.normpath(name).replace("\\", "/")
    if normalised.startswith("../") or normalised == ".." or "/../" in normalised:
        raise UnsafeArchive(f"path traversal in archive: {name!r}")
    return normalised


def _safe_join(root: Path, name: str) -> Path:
    target = (root / name).resolve()
    root_resolved = root.resolve()
    if target != root_resolved and root_resolved not in target.parents:
        raise UnsafeArchive(f"member escapes extraction root: {name!r}")
    return target


def _write_stream(src, dest: Path, budget_left: int) -> int:
    """Copy with a hard cap, measuring what is actually written."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with dest.open("wb") as out:
        while True:
            chunk = src.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_FILE_BYTES:
                raise UnsafeArchive(
                    f"{dest.name} exceeds the {MAX_FILE_BYTES // 1024 // 1024} MB per-file limit"
                )
            if written > budget_left:
                raise UnsafeArchive("archive exceeds the total extraction budget")
            out.write(chunk)
    return written


def extract_zip(path: Path, dest: Path) -> ExtractResult:
    result = ExtractResult(root=dest)
    with zipfile.ZipFile(path) as zf:
        members = zf.infolist()
        if len(members) > MAX_ENTRIES:
            raise UnsafeArchive(f"archive has {len(members)} entries (max {MAX_ENTRIES})")
        for info in members:
            name = _check_member_name(info.filename)
            # Unix mode lives in the top 16 bits; 0xA000 is S_IFLNK.
            mode = info.external_attr >> 16
            if mode and (mode & 0xF000) == 0xA000:
                result.skipped.append(f"{name} (symlink)")
                continue
            target = _safe_join(dest, name)
            if info.is_dir() or name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > MAX_FILE_BYTES:
                result.skipped.append(f"{name} (declared {info.file_size} bytes)")
                continue
            with zf.open(info) as src:
                written = _write_stream(src, target, MAX_TOTAL_BYTES - result.bytes_written)
            result.bytes_written += written
            result.files += 1
    return result


def extract_tar(path: Path, dest: Path) -> ExtractResult:
    result = ExtractResult(root=dest)
    with tarfile.open(path, "r:*") as tf:
        count = 0
        for member in tf:
            count += 1
            if count > MAX_ENTRIES:
                raise UnsafeArchive(f"archive has over {MAX_ENTRIES} entries")
            if member.issym() or member.islnk():
                result.skipped.append(f"{member.name} (link)")
                continue
            if member.isdev() or member.isfifo():
                result.skipped.append(f"{member.name} (special file)")
                continue
            name = _check_member_name(member.name)
            target = _safe_join(dest, name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                result.skipped.append(f"{name} (unsupported type)")
                continue
            if member.size > MAX_FILE_BYTES:
                result.skipped.append(f"{name} (declared {member.size} bytes)")
                continue
            src = tf.extractfile(member)
            if src is None:
                result.skipped.append(f"{name} (unreadable)")
                continue
            written = _write_stream(src, target, MAX_TOTAL_BYTES - result.bytes_written)
            result.bytes_written += written
            result.files += 1
    return result


def extract(path: Path, dest: Path) -> ExtractResult:
    """Extract a zip or tarball into ``dest``, refusing anything hostile."""
    dest.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(path):
        return extract_zip(path, dest)
    if tarfile.is_tarfile(path):
        return extract_tar(path, dest)
    raise UnsafeArchive(f"{path.name} is not a readable zip or tar archive")


def cleanup(root: Path) -> None:
    shutil.rmtree(root, ignore_errors=True)
