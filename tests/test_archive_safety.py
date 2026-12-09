"""Archive extraction must survive hostile input."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from vibecheck.inputs.archive_safe import (
    MAX_FILE_BYTES,
    UnsafeArchive,
    extract,
)


def _zip(tmp_path: Path, entries: dict[str, bytes], *, name: str = "a.zip") -> Path:
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        for member, data in entries.items():
            zf.writestr(member, data)
    return path


def test_zip_path_traversal_refused(tmp_path):
    archive = _zip(tmp_path, {"../../pwned.txt": b"x"})
    with pytest.raises(UnsafeArchive, match="traversal"):
        extract(archive, tmp_path / "out")


def test_zip_absolute_path_refused(tmp_path):
    archive = _zip(tmp_path, {"/etc/cron.d/pwn": b"x"})
    with pytest.raises(UnsafeArchive, match="absolute"):
        extract(archive, tmp_path / "out")


def test_zip_symlink_is_skipped_not_followed(tmp_path):
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("secrets")
        info.external_attr = (0xA1FF << 16)       # S_IFLNK | 0777
        zf.writestr(info, "/etc/passwd")
        zf.writestr("ok.txt", "fine")
    result = extract(path, tmp_path / "out")
    assert result.files == 1
    assert any("symlink" in s for s in result.skipped)
    assert not (tmp_path / "out" / "secrets").is_symlink()


def test_tar_symlink_is_skipped(tmp_path):
    path = tmp_path / "a.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        link = tarfile.TarInfo("evil")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        data = b"fine"
        member = tarfile.TarInfo("ok.txt")
        member.size = len(data)
        tf.addfile(member, io.BytesIO(data))
    result = extract(path, tmp_path / "out")
    assert result.files == 1
    assert any("link" in s for s in result.skipped)


def test_tar_traversal_refused(tmp_path):
    path = tmp_path / "evil.tar"
    with tarfile.open(path, "w") as tf:
        data = b"x"
        member = tarfile.TarInfo("../../escape.txt")
        member.size = len(data)
        tf.addfile(member, io.BytesIO(data))
    with pytest.raises(UnsafeArchive, match="traversal"):
        extract(path, tmp_path / "out")


class _Zeros(io.RawIOBase):
    """Endless zero stream, so a huge member costs no memory to build."""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        buffer[:] = b"\0" * len(buffer)
        return len(buffer)


def test_oversized_declared_file_is_skipped(tmp_path):
    path = tmp_path / "big.tar"
    with tarfile.open(path, "w") as tf:
        member = tarfile.TarInfo("huge.bin")
        member.size = MAX_FILE_BYTES + 1
        tf.addfile(member, io.BufferedReader(_Zeros()))
    result = extract(path, tmp_path / "out")
    assert result.files == 0
    assert any("huge.bin" in s for s in result.skipped)
    assert not (tmp_path / "out" / "huge.bin").exists()


def test_normal_archive_extracts(tmp_path):
    archive = _zip(tmp_path, {
        "app/package.json": b'{"name":"demo"}',
        "app/src/App.tsx": b"export default function App(){return null}",
    })
    result = extract(archive, tmp_path / "out")
    assert result.files == 2
    assert (tmp_path / "out" / "app" / "package.json").is_file()


def test_not_an_archive(tmp_path):
    bogus = tmp_path / "notes.txt"
    bogus.write_text("hello")
    with pytest.raises(UnsafeArchive, match="not a readable"):
        extract(bogus, tmp_path / "out")
