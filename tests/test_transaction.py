import getpass
import lzma
import multiprocessing
import os
import pathlib
import stat
import sys

import pytest

import py7zr
import py7zr.cli
import py7zr.transaction
from py7zr.callbacks import ExtractCallback
from py7zr.exceptions import (
    Bad7zFile,
    CrcError,
    TransactionCancelled,
    TransactionValidationError,
)
from py7zr.transaction import validate_member_name

testdata_path = pathlib.Path(os.path.dirname(__file__)).joinpath("data")
os.umask(0o022)

SECRET = "secret"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def snapshot(root: pathlib.Path) -> dict:
    """Record every entry under root (bytes, mode and mtime) for comparison."""
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            p = pathlib.Path(dirpath).joinpath(name)
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                result[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                result[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_mtime_ns)
            else:
                result[rel] = ("file", p.read_bytes(), stat.S_IMODE(st.st_mode), st.st_mtime_ns)
    return result


def assert_no_staging(root: pathlib.Path):
    assert list(root.glob(".py7zr-tx-*")) == []
    assert list(root.glob("**/.py7zr-tx-*")) == []


def make_archive(path: pathlib.Path, files: dict, rename: dict | None = None):
    """Create an archive with the py7zr writer.

    ``rename`` patches member names in the header before closing, which is
    how names are injected that the writer itself would sanitize away.
    """
    with py7zr.SevenZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(data, name)
        if rename:
            for file_info in archive.header.files_info.files:
                if file_info["filename"] in rename:
                    file_info["filename"] = rename[file_info["filename"]]
    return path


class RecordingCallback(ExtractCallback):
    def __init__(self, cancel: bool = False):
        self.events: list = []
        self.cancel = cancel

    def report_start_preparation(self):
        self.events.append("pre")

    def report_start(self, processing_file_path, processing_bytes):
        self.events.append(("start", processing_file_path))

    def report_update(self, decompressed_bytes):
        self.events.append("update")
        if self.cancel:
            return False
        return None

    def report_end(self, processing_file_path, wrote_bytes):
        self.events.append(("end", processing_file_path))

    def report_warning(self, message):
        self.events.append(("warning", message))

    def report_postprocess(self):
        self.events.append("post")


def _concurrent_extract(archive, password, target, barrier, queue):
    barrier.wait(timeout=30)
    try:
        with py7zr.SevenZipFile(archive, "r", password=password) as a:
            a.extractall(path=target, transaction=True)
        queue.put("ok")
    except Exception as e:
        queue.put(type(e).__name__)


# ---------------------------------------------------------------------------
# member name validation
# ---------------------------------------------------------------------------
@pytest.mark.unit
@pytest.mark.parametrize("name", ["a.txt", "a/b/c.txt", "a/b/", "a-b_c/d e.txt"])
def test_validate_member_name_good(name):
    segments = validate_member_name(name)
    assert segments == tuple(s for s in name.split("/") if s)


@pytest.mark.unit
@pytest.mark.parametrize(
    "name",
    [
        "/abs.txt",
        "/a/b.txt",
        "C:/win.txt",
        "C:\\win.txt",
        "a\\b.txt",
        "..\\a.txt",
        "./a.txt",
        "a/./b.txt",
        "../a.txt",
        "a/../b.txt",
        "a//b.txt",
        "",
        "/",
        "a\x00b.txt",
    ],
)
def test_validate_member_name_bad(name):
    with pytest.raises(TransactionValidationError):
        validate_member_name(name)


# ---------------------------------------------------------------------------
# successful transactions
# ---------------------------------------------------------------------------
@pytest.mark.files
def test_transaction_extractall_matches_classic_extraction(tmp_path):
    """A committed transaction delivers the same tree as classic extraction."""
    reference = tmp_path / "reference"
    reference.mkdir()
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=reference)
    target = tmp_path / "target"
    target.mkdir()
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=target, transaction=True)
    assert snapshot(target) == snapshot(reference)
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_extractall_success(tmp_path):
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=tmp_path, transaction=True)
    assert tmp_path.joinpath("test1.txt").open("rb").read() == b"This file is located in the root."
    assert tmp_path.joinpath("test/test2.txt").open("rb").read() == b"This file is located in a folder."
    st = tmp_path.joinpath("test1.txt").stat()
    assert stat.S_IMODE(st.st_mode) == 0o644
    assert st.st_mtime == 1142459028.0
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_overwrite_regular_file(tmp_path):
    """A pre-existing regular file is replaced with content and attributes."""
    old = tmp_path / "test1.txt"
    old.write_bytes(b"OLD CONTENT")
    os.chmod(old, 0o640)
    os.utime(old, ns=(1000000000_000_000_000, 1000000000_000_000_000))
    keep = tmp_path / "keep.txt"
    keep.write_bytes(b"untouched")
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=tmp_path, transaction=True)
    assert old.read_bytes() == b"This file is located in the root."
    st = old.stat()
    assert stat.S_IMODE(st.st_mode) == 0o644
    assert st.st_mtime == 1142459028.0
    assert keep.read_bytes() == b"untouched"
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_directory_attributes_applied(tmp_path):
    """Archive attributes of a selected directory member are landed."""
    d = tmp_path / "test"
    d.mkdir()
    os.chmod(d, 0o755)
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=tmp_path, transaction=True)
    st = d.stat()
    assert stat.S_IMODE(st.st_mode) == 0o700
    assert st.st_mtime == 1142459681.0


@pytest.mark.files
def test_transaction_extract_targets_of_solid_archive(tmp_path):
    """Unselected members are not written, but solid streams are consumed."""
    target = tmp_path / "only_last"
    target.mkdir()
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        # test1.txt is stored after test/test2.txt in the same solid block:
        # the unselected member must be consumed to decode the selected one.
        archive.extract(path=target, targets=["test1.txt"], transaction=True)
    assert target.joinpath("test1.txt").read_bytes() == b"This file is located in the root."
    assert not target.joinpath("test").exists()
    assert_no_staging(target)
    target2 = tmp_path / "only_first"
    target2.mkdir()
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extract(path=target2, targets=["test/test2.txt"], transaction=True)
    assert target2.joinpath("test/test2.txt").read_bytes() == b"This file is located in a folder."
    assert not target2.joinpath("test1.txt").exists()
    assert_no_staging(target2)


@pytest.mark.files
def test_transaction_extract_no_matching_target(tmp_path):
    before = snapshot(tmp_path)
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extract(path=tmp_path, targets=["no-such-member"], transaction=True)
    assert snapshot(tmp_path) == before
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_empty_archive(tmp_path):
    with py7zr.SevenZipFile(testdata_path.joinpath("empty.7z").open("rb")) as archive:
        archive.extractall(path=tmp_path, transaction=True)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.files
def test_transaction_encrypted_success(tmp_path):
    with py7zr.SevenZipFile(testdata_path.joinpath("encrypted_1.7z").open("rb"), password=SECRET) as archive:
        archive.extractall(path=tmp_path, transaction=True)
    assert tmp_path.joinpath("test1.txt").read_bytes() == b"This file is located in the root."
    assert tmp_path.joinpath("test/test2.txt").read_bytes() == b"This file is located in a folder."
    assert_no_staging(tmp_path)


# ---------------------------------------------------------------------------
# failures roll the directory back
# ---------------------------------------------------------------------------
@pytest.mark.files
def test_transaction_crc_error_rolls_back(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    os.chmod(src, 0o700)
    old = src / "setup.py"
    old.write_bytes(b"OLD SETUP")
    os.chmod(old, 0o600)
    os.utime(old, ns=(1111111111_000_000_000, 1111111111_000_000_000))
    root_stat = os.lstat(tmp_path)
    before = snapshot(tmp_path)
    with pytest.raises(CrcError):
        with py7zr.SevenZipFile(testdata_path.joinpath("crc_corrupted.7z").open("rb")) as archive:
            archive.extractall(path=tmp_path, transaction=True)
    # the overwritten file got its bytes, mode and mtime back
    assert old.read_bytes() == b"OLD SETUP"
    st = os.lstat(old)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert st.st_mtime_ns == 1111111111_000_000_000
    # entries created by the batch are gone
    assert not (tmp_path / "src" / "scripts").exists()
    assert not (tmp_path / "src" / "setup.cfg").exists()
    # the whole tree, including the target directory itself, is restored
    assert snapshot(tmp_path) == before
    after_root = os.lstat(tmp_path)
    assert stat.S_IMODE(after_root.st_mode) == stat.S_IMODE(root_stat.st_mode)
    assert after_root.st_mtime_ns == root_stat.st_mtime_ns
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_wrong_password_rolls_back(tmp_path):
    old = tmp_path / "test1.txt"
    old.write_bytes(b"OLD CONTENT")
    os.chmod(old, 0o640)
    os.utime(old, ns=(1000000000_000_000_000, 1000000000_000_000_000))
    before = snapshot(tmp_path)
    with pytest.raises(lzma.LZMAError):
        with py7zr.SevenZipFile(testdata_path.joinpath("encrypted_1.7z").open("rb"), password="badsecret") as archive:
            archive.extractall(path=tmp_path, transaction=True)
    assert snapshot(tmp_path) == before
    assert old.read_bytes() == b"OLD CONTENT"
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_truncated_archive(tmp_path):
    truncated = tmp_path / "truncated.7z"
    raw = testdata_path.joinpath("solid.7z").read_bytes()
    truncated.write_bytes(raw[: len(raw) - 24])
    target = tmp_path / "target"
    target.mkdir()
    keep = target / "keep.txt"
    keep.write_bytes(b"untouched")
    before = snapshot(target)
    with pytest.raises(Bad7zFile):
        with py7zr.SevenZipFile(truncated.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_corrupted_payload_rolls_back(tmp_path):
    """Corrupt a byte of the packed stream of a self-made archive."""
    archive_path = tmp_path / "crafted.7z"
    make_archive(archive_path, {"a.txt": b"A" * 128, "b.txt": b"B" * 128})
    raw = bytearray(archive_path.read_bytes())
    raw[40] ^= 0xFF  # packed streams start right after the 32 byte signature header
    archive_path.write_bytes(bytes(raw))
    target = tmp_path / "target"
    target.mkdir()
    old = target / "a.txt"
    old.write_bytes(b"OLD")
    before = snapshot(target)
    with pytest.raises((lzma.LZMAError, CrcError, Bad7zFile)):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_publish_interruption_rolls_back(tmp_path, monkeypatch):
    """An exception in the publish phase restores the pre-call state."""
    archive_path = tmp_path / "crafted.7z"
    make_archive(archive_path, {"old.txt": b"NEW CONTENT", "newdir/new.txt": b"NEW"})
    old = tmp_path / "old.txt"
    old.write_bytes(b"OLD CONTENT")
    os.chmod(old, 0o640)
    os.utime(old, ns=(1234567890_000_000_000, 1234567890_000_000_000))
    before = snapshot(tmp_path)

    def boom(path, properties):
        raise RuntimeError("simulated publish failure")

    monkeypatch.setattr(py7zr.transaction, "set_member_properties", boom)
    with pytest.raises(RuntimeError, match="simulated publish failure"):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=tmp_path, transaction=True)
    # the file that was already replaced by rename is back with its
    # original bytes, mode and mtime, and the new entries are removed
    assert old.read_bytes() == b"OLD CONTENT"
    st = os.lstat(old)
    assert stat.S_IMODE(st.st_mode) == 0o640
    assert st.st_mtime_ns == 1234567890_000_000_000
    assert not (tmp_path / "newdir").exists()
    assert snapshot(tmp_path) == before
    assert_no_staging(tmp_path)


@pytest.mark.files
def test_transaction_publish_interruption_with_readonly_dir(tmp_path, monkeypatch):
    """Rollback copes with directories the archive made non-writable."""
    srcdir = tmp_path / "srcdir"
    srcdir.mkdir()
    os.chmod(srcdir, 0o500)
    archive_path = tmp_path / "crafted.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.write(srcdir, "d")
        archive.writestr(b"content", "d/f.txt")
    target = tmp_path / "target"
    target.mkdir()
    real_setter = py7zr.transaction.set_member_properties

    def flaky(path, properties):
        # apply the archive attributes, then fail on the last member
        real_setter(path, properties)
        if pathlib.Path(path).name == "d":
            raise RuntimeError("simulated publish failure")

    monkeypatch.setattr(py7zr.transaction, "set_member_properties", flaky)
    with pytest.raises(RuntimeError, match="simulated publish failure"):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    # the read-only directory created by the batch and its content are gone
    assert not (target / "d").exists()
    assert list(target.iterdir()) == []
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_failed_batch_keeps_committed_writes(tmp_path, monkeypatch):
    """A failing batch never undoes what an earlier batch committed."""
    make_archive(tmp_path / "a.7z", {"shared.txt": b"committed by A"})
    make_archive(tmp_path / "b.7z", {"shared.txt": b"replaced by B", "other.txt": b"other"})
    target = tmp_path / "target"
    target.mkdir()
    with py7zr.SevenZipFile((tmp_path / "a.7z").open("rb")) as archive:
        archive.extractall(path=target, transaction=True)
    assert (target / "shared.txt").read_bytes() == b"committed by A"

    def boom(path, properties):
        raise RuntimeError("simulated publish failure")

    monkeypatch.setattr(py7zr.transaction, "set_member_properties", boom)
    with pytest.raises(RuntimeError):
        with py7zr.SevenZipFile((tmp_path / "b.7z").open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    # the rollback restored the content committed by batch A, and removed
    # the entries batch B had already published
    assert (target / "shared.txt").read_bytes() == b"committed by A"
    assert not (target / "other.txt").exists()
    assert_no_staging(target)


# ---------------------------------------------------------------------------
# batch rejection
# ---------------------------------------------------------------------------
@pytest.mark.files
@pytest.mark.parametrize(
    "evil",
    [
        "/absolute.txt",
        "../escape.txt",
        "a/../escape.txt",
        "a/./dot.txt",
        "./dot.txt",
        "C:/drive.txt",
    ],
)
def test_transaction_bad_member_name_rejected(tmp_path, evil):
    archive_path = tmp_path / "evil.7z"
    make_archive(archive_path, {"placeholder.txt": b"x"}, rename={"placeholder.txt": evil})
    target = tmp_path / "target"
    target.mkdir()
    keep = target / "keep.txt"
    keep.write_bytes(b"untouched")
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert not (tmp_path / "escape.txt").exists()
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_backslash_member_name_rejected(tmp_path):
    """A backslash in a member name rejects the batch.

    The 7z header reader normalizes "\\" to "/" on disk, so the name is
    injected into the in-memory file list to exercise the check.
    """
    archive_path = tmp_path / "evil.7z"
    make_archive(archive_path, {"placeholder.txt": b"x"})
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.files.files_list[0]["filename"] = "back\\slash.txt"
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_absolute_name_silently_renamed_without_transaction(tmp_path):
    """Contrast: the classic mode silently strips a leading slash."""
    archive_path = tmp_path / "evil.7z"
    make_archive(archive_path, {"placeholder.txt": b"x"}, rename={"placeholder.txt": "/absolute.txt"})
    target = tmp_path / "target"
    target.mkdir()
    with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
        archive.extractall(path=target)
    assert (target / "absolute.txt").read_bytes() == b"x"
    target2 = tmp_path / "target2"
    target2.mkdir()
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target2, transaction=True)
    assert not (target2 / "absolute.txt").exists()


@pytest.mark.files
def test_transaction_duplicate_targets_rejected(tmp_path):
    archive_path = tmp_path / "dup.7z"
    make_archive(archive_path, {"dup.txt": b"one", "other.txt": b"x"}, rename={"other.txt": "dup.txt"})
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_file_dir_occupancy_conflict_rejected(tmp_path):
    # a regular file member "a" and a member "a/b" cannot both be delivered
    archive_path = tmp_path / "conflict.7z"
    make_archive(archive_path, {"a": b"file", "a/b": b"nested"})
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_file_member_over_directory_rejected(tmp_path):
    archive_path = tmp_path / "crafted.7z"
    make_archive(archive_path, {"conf": b"file"})
    target = tmp_path / "target"
    target.mkdir()
    (target / "conf").mkdir()
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before


@pytest.mark.files
def test_transaction_dir_member_over_file_rejected(tmp_path):
    d = tmp_path / "srcdir"
    d.mkdir()
    archive_path = tmp_path / "crafted.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.write(d, "conf")
    target = tmp_path / "target"
    target.mkdir()
    (target / "conf").write_bytes(b"file")
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before


@pytest.mark.files
def test_transaction_symlink_member_rejected(tmp_path):
    real = tmp_path / "real.txt"
    real.write_bytes(b"target")
    link = tmp_path / "srclink"
    link.symlink_to("real.txt")
    archive_path = tmp_path / "links.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.write(link, "link")
        archive.writestr(b"content", "plain.txt")
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(target)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    # selecting only the plain file works: the unselected link is skipped
    with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
        archive.extract(path=target, targets=["plain.txt"], transaction=True)
    assert (target / "plain.txt").read_bytes() == b"content"
    assert not (target / "link").exists()
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_symlink_on_target_path_rejected(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    archive_path = tmp_path / "crafted.7z"
    make_archive(archive_path, {"link/evil.txt": b"evil", "evil.txt": b"evil"})
    target = tmp_path / "target"
    target.mkdir()
    (target / "link").symlink_to(outside)
    (target / "evil.txt").symlink_to(outside / "dummy")
    before = snapshot(target)
    before_outside = snapshot(outside)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extractall(path=target, transaction=True)
    assert snapshot(target) == before
    assert snapshot(outside) == before_outside
    # selecting only the member whose path is symlink-free also fails,
    # because its own target is a symlink
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(archive_path.open("rb")) as archive:
            archive.extract(path=target, targets=["evil.txt"], transaction=True)
    assert snapshot(target) == before
    assert_no_staging(target)


@pytest.mark.files
def test_transaction_target_directory_must_exist(tmp_path):
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
            archive.extractall(path=tmp_path / "missing", transaction=True)


@pytest.mark.files
def test_transaction_target_must_be_plain_directory(tmp_path):
    afile = tmp_path / "afile"
    afile.write_bytes(b"x")
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
            archive.extractall(path=afile, transaction=True)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(TransactionValidationError):
        with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
            archive.extractall(path=link, transaction=True)
    assert list(real.iterdir()) == []


@pytest.mark.files
def test_transaction_factory_combination_rejected(tmp_path):
    factory = py7zr.io.BytesIOFactory(64)
    with pytest.raises(ValueError):
        with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
            archive.extractall(path=tmp_path, factory=factory, transaction=True)


# ---------------------------------------------------------------------------
# callback contract
# ---------------------------------------------------------------------------
@pytest.mark.files
def test_transaction_callback_events_on_success(tmp_path):
    callback = RecordingCallback()
    with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
        archive.extractall(path=tmp_path, callback=callback, transaction=True)
    assert callback.events[0] == "pre"
    assert ("start", "test1.txt") in callback.events
    assert "update" in callback.events
    # every member completion is reported, followed by the post process event
    ends = [e for e in callback.events if isinstance(e, tuple) and e[0] == "end"]
    assert ends == [("end", "test"), ("end", "test/test2.txt"), ("end", "test1.txt")]
    assert callback.events[-1] == "post"


@pytest.mark.files
def test_transaction_callback_events_on_failure(tmp_path):
    callback = RecordingCallback()
    with pytest.raises(CrcError):
        with py7zr.SevenZipFile(testdata_path.joinpath("crc_corrupted.7z").open("rb")) as archive:
            archive.extractall(path=tmp_path, callback=callback, transaction=True)
    # a failed batch never reports member completion nor post processing
    assert not [e for e in callback.events if isinstance(e, tuple) and e[0] == "end"]
    assert "post" not in callback.events


@pytest.mark.files
def test_transaction_cancel_via_callback(tmp_path):
    old = tmp_path / "test1.txt"
    old.write_bytes(b"OLD CONTENT")
    before = snapshot(tmp_path)
    callback = RecordingCallback(cancel=True)
    with pytest.raises(TransactionCancelled):
        with py7zr.SevenZipFile(testdata_path.joinpath("solid.7z").open("rb")) as archive:
            archive.extractall(path=tmp_path, callback=callback, transaction=True)
    # the worker stopped and the batch was rolled back
    assert snapshot(tmp_path) == before
    assert not (tmp_path / "test").exists()
    assert not [e for e in callback.events if isinstance(e, tuple) and e[0] == "end"]
    assert "post" not in callback.events
    assert_no_staging(tmp_path)


# ---------------------------------------------------------------------------
# concurrency: two processes, one target directory
# ---------------------------------------------------------------------------
@pytest.mark.files
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="transaction mode targets Linux")
def test_transaction_concurrent_processes(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    keep = target / "keep.txt"
    keep.write_bytes(b"untouched")
    ctx = multiprocessing.get_context("fork")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    good = ctx.Process(
        target=_concurrent_extract,
        args=(str(testdata_path / "solid.7z"), None, str(target), barrier, queue),
    )
    bad = ctx.Process(
        target=_concurrent_extract,
        args=(str(testdata_path / "crc_corrupted.7z"), None, str(target), barrier, queue),
    )
    good.start()
    bad.start()
    good.join(60)
    bad.join(60)
    assert not good.is_alive() and not bad.is_alive()
    results = sorted([queue.get(timeout=10), queue.get(timeout=10)])
    assert results == ["CrcError", "ok"]
    # equivalent to a sequential execution: the good batch is delivered,
    # the failed batch left nothing behind
    assert (target / "test1.txt").read_bytes() == b"This file is located in the root."
    assert (target / "test" / "test2.txt").read_bytes() == b"This file is located in a folder."
    assert not (target / "src").exists()
    assert keep.read_bytes() == b"untouched"
    assert_no_staging(target)


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------
@pytest.mark.cli
def test_cli_transaction_extract(tmp_path):
    arcfile = os.path.join(testdata_path, "solid.7z")
    cli = py7zr.cli.Cli()
    result = cli.run(["x", arcfile, str(tmp_path), "--transaction"])
    assert result == 0
    assert tmp_path.joinpath("test1.txt").read_bytes() == b"This file is located in the root."
    assert tmp_path.joinpath("test/test2.txt").read_bytes() == b"This file is located in a folder."
    assert_no_staging(tmp_path)


@pytest.mark.cli
def test_cli_transaction_extract_member(tmp_path):
    arcfile = os.path.join(testdata_path, "solid.7z")
    cli = py7zr.cli.Cli()
    result = cli.run(["x", arcfile, str(tmp_path), "--transaction", "--files", "test1.txt"])
    assert result == 0
    assert tmp_path.joinpath("test1.txt").read_bytes() == b"This file is located in the root."
    assert not tmp_path.joinpath("test").exists()


@pytest.mark.cli
def test_cli_transaction_crc_error(tmp_path):
    old = tmp_path / "src"
    old.mkdir()
    setup = old / "setup.py"
    setup.write_bytes(b"OLD SETUP")
    before = snapshot(tmp_path)
    arcfile = os.path.join(testdata_path, "crc_corrupted.7z")
    cli = py7zr.cli.Cli()
    result = cli.run(["x", arcfile, str(tmp_path), "--transaction"])
    assert result == 1
    assert snapshot(tmp_path) == before
    assert_no_staging(tmp_path)


@pytest.mark.cli
def test_cli_transaction_rejected_batch(tmp_path):
    archive_path = tmp_path / "evil.7z"
    make_archive(archive_path, {"placeholder.txt": b"x"}, rename={"placeholder.txt": "../evil.txt"})
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(target)
    cli = py7zr.cli.Cli()
    result = cli.run(["x", str(archive_path), str(target), "--transaction"])
    assert result == 1
    assert snapshot(target) == before
    assert not (tmp_path / "evil.txt").exists()


@pytest.mark.cli
def test_cli_transaction_encrypted_wrong_password(monkeypatch, tmp_path):
    def _getpasswd():
        return "badsecret"

    monkeypatch.setattr(getpass, "getpass", _getpasswd)
    before = snapshot(tmp_path)
    arcfile = os.path.join(testdata_path, "encrypted_1.7z")
    cli = py7zr.cli.Cli()
    result = cli.run(["x", "--password", arcfile, str(tmp_path), "--transaction"])
    assert result == 1
    assert snapshot(tmp_path) == before
    assert_no_staging(tmp_path)


@pytest.mark.cli
def test_cli_transaction_encrypted_success(monkeypatch, tmp_path):
    def _getpasswd():
        return SECRET

    monkeypatch.setattr(getpass, "getpass", _getpasswd)
    arcfile = os.path.join(testdata_path, "encrypted_1.7z")
    cli = py7zr.cli.Cli()
    result = cli.run(["x", "--password", arcfile, str(tmp_path), "--transaction"])
    assert result == 0
    assert tmp_path.joinpath("test1.txt").read_bytes() == b"This file is located in the root."
