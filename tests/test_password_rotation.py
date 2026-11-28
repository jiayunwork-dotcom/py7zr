#
# Tests for password rotation (py7zr.rotation.rotate_password).
#
# These tests follow the archive-building conventions used in
# tests/test_encryption.py and reuse the tests/data/encrypted_*.7z fixtures.
#
import builtins
import os
import pathlib
import tracemalloc

import pytest

import py7zr
from py7zr.properties import (
    FILTER_CRYPTO_AES256_SHA256,
    FILTER_LZMA,
)
from py7zr.rotation import rotate_password
from py7zr.compressor import AESDecompressor, SupportedMethods

testdata_path = pathlib.Path(os.path.dirname(__file__)).joinpath("data")
os.umask(0o022)

OLD_PASSWORD = "secret"
NEW_PASSWORD = "rotated-secret"
# A byte canary large enough that random data cannot match it by accident.
CANARY = b"PLAINTEXT-CANARY-do-not-write-me-to-disk-0123456789" * 64


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _extract_hashes(archive_path, password):
    """Return (names, {name: sha256-hex of member content})."""
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        names = ar.namelist()
        factory = py7zr.io.HashIOFactory()
        ar.extractall(factory=factory)
        hashes = {name: product.hash.hexdigest() for name, product in factory.products.items()}
    return names, hashes


def _extract_to_memory(archive_path, password):
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        factory = py7zr.io.BytesIOFactory(limit=1 << 30)
        ar.extractall(factory=factory)
        return {name: product._buffer.getvalue() for name, product in factory.products.items()}


def _aes_ivs(archive_path, password):
    """Collect the IV bytes of every data-folder AES coder and, when present,
    of the encrypted header folder."""
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        ivs = []
        for folder in ar.header.main_streams.unpackinfo.folders:
            props = folder.coders[0]["properties"]
            ivs.append(_iv_from_properties(props))
        header_iv = None
        if ar.header.header_encryption and ar.header.header_coders:
            for coder in ar.header.header_coders:
                if SupportedMethods.get_filter_id(coder) == FILTER_CRYPTO_AES256_SHA256:
                    header_iv = _iv_from_properties(coder["properties"])
        return ivs, header_iv


def _iv_from_properties(props):
    firstbyte = props[0]
    saltsize = (firstbyte >> 7) & 1
    ivsize = (firstbyte >> 6) & 1
    secondbyte = props[1]
    saltsize += secondbyte >> 4
    ivsize += secondbyte & 0x0F
    return props[2 + saltsize : 2 + saltsize + ivsize]


def _inner_compressed_bytes(archive_path, password, folder_index):
    """Decrypt only the outer AES layer of one folder and return the compressed
    bytes of the inner content coders, with AES padding removed."""
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        streams = ar.header.main_streams
        folder = streams.unpackinfo.folders[folder_index]
        packsize = streams.packinfo.packsizes[folder_index]
        pos = ar.afterheader + streams.packinfo.packpos + streams.packinfo.packpositions[folder_index]
        ar.fp.seek(pos)
        decryptor = AESDecompressor(folder.coders[0]["properties"], password)
        plain = b""
        remaining = packsize
        while remaining > 0:
            block = ar.fp.read(min(1 << 20, remaining))
            if not block:
                raise AssertionError("truncated packed stream")
            remaining -= len(block)
            plain += decryptor.decompress(block)
        plain += decryptor.decompress(b"")
        # Drop the trailing zero padding added by the AES encoder.  The inner
        # content stream has a declared size that excludes that padding.
        inner_size = folder.unpacksizes[0]
        return plain[:inner_size]


def _solid_layout(archive_path, password):
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        streams = ar.header.main_streams
        return {
            "numfolders": streams.unpackinfo.numfolders,
            "num_unpackstreams_folders": list(streams.substreamsinfo.num_unpackstreams_folders),
            "unpacksizes": list(streams.substreamsinfo.unpacksizes or []),
            "solid": [f.solid for f in streams.unpackinfo.folders],
            "methods": [[c["method"] for c in f.coders] for f in streams.unpackinfo.folders],
            "packsizes": list(streams.packinfo.packsizes),
        }


def _attributes(archive_path, password):
    with py7zr.SevenZipFile(archive_path, "r", password=password) as ar:
        return [
            (f["filename"], f["emptystream"], f.get("attributes"), f.get("lastwritetime"))
            for f in ar.header.files_info.files
        ]


class _DiskWriteAudit:
    """Record every writable open() while active and capture what is written.

    The rotation may only write the destination archive (ciphertext).  Any
    other file appearing in the working directory, or any write containing the
    plaintext canary, is a violation.
    """

    def __init__(self, workdir):
        self.workdir = pathlib.Path(workdir)
        self._real_open = builtins.open
        self.events = []

    def __enter__(self):
        real_open = self._real_open
        workdir = self.workdir
        events = self.events

        def auditing_open(file, mode="r", *args, **kwargs):
            fp = real_open(file, mode, *args, **kwargs)
            if any(ch in mode for ch in ("w", "a", "+")):
                events.append((os.fspath(file), mode))
                if "w" in mode or "a" in mode or "+" in mode:
                    return _AuditingFile(fp, workdir, events, os.fspath(file))
            return fp

        builtins.open = auditing_open
        return self

    def __exit__(self, *exc):
        builtins.open = self._real_open

    def writable_paths(self):
        return sorted({path for path, _mode in self.events})


class _AuditingFile:
    def __init__(self, fp, workdir, events, path):
        self._fp = fp
        self._workdir = pathlib.Path(workdir)
        self._events = events
        self._path = path

    def write(self, data):
        if isinstance(data, (bytes, bytearray)) and CANARY in bytes(data):
            raise AssertionError(f"plaintext canary written to {self._path}")
        return self._fp.write(data)

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._fp, name)

    def __enter__(self):
        self._fp.__enter__()
        return self

    def __exit__(self, *exc):
        return self._fp.__exit__(*exc)


# ---------------------------------------------------------------------------
# Fixture-based rotation: basic properties
# ---------------------------------------------------------------------------
@pytest.mark.files
@pytest.mark.parametrize(
    "fixture_name",
    ["encrypted_1.7z", "encrypted_2.7z", "encrypted_3.7z", "encrypted_5.7z", "encrypted_6.7z"],
)
def test_rotate_fixture_roundtrip(tmp_path, fixture_name):
    src = testdata_path.joinpath(fixture_name)
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert dst.exists()
    # New password reads the archive fully.
    names_new, hashes_new = _extract_hashes(dst, NEW_PASSWORD)
    names_src, hashes_src = _extract_hashes(src, OLD_PASSWORD)
    assert names_new == names_src
    assert hashes_new == hashes_src


@pytest.mark.files
def test_rotate_preserves_solid_groups_and_pack_sizes(tmp_path):
    src = testdata_path.joinpath("encrypted_2.7z")  # multi-folder, one solid
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert _solid_layout(src, OLD_PASSWORD) == _solid_layout(dst, NEW_PASSWORD)


@pytest.mark.files
def test_rotate_preserves_names_and_attributes(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert _attributes(src, OLD_PASSWORD) == _attributes(dst, NEW_PASSWORD)


@pytest.mark.files
def test_inner_compressed_bytes_are_identical(tmp_path):
    """Requirement: after removing AES and its padding the compressed bytes of
    every folder must be byte-for-byte equal; the content compressor never runs.
    """
    src = testdata_path.joinpath("encrypted_2.7z")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    for folder_index in range(2):
        before = _inner_compressed_bytes(src, OLD_PASSWORD, folder_index)
        after = _inner_compressed_bytes(dst, NEW_PASSWORD, folder_index)
        assert before == after


@pytest.mark.files
def test_each_folder_gets_a_fresh_iv(tmp_path):
    src = testdata_path.joinpath("encrypted_2.7z")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    old_ivs, _ = _aes_ivs(src, OLD_PASSWORD)
    new_ivs, _ = _aes_ivs(dst, NEW_PASSWORD)
    assert len(old_ivs) == len(new_ivs) == 2
    assert all(old != new for old, new in zip(old_ivs, new_ivs))
    # Two independent rotations must not reuse IVs.
    dst2 = tmp_path.joinpath("rotated2.7z")
    rotate_password(src, dst2, OLD_PASSWORD, NEW_PASSWORD)
    ivs2, _ = _aes_ivs(dst2, NEW_PASSWORD)
    assert all(a != b for a, b in zip(new_ivs, ivs2))


@pytest.mark.files
def test_old_password_fails_content_check(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    with pytest.raises(Exception):
        with py7zr.SevenZipFile(dst, "r", password=OLD_PASSWORD) as ar:
            ar.extractall(factory=py7zr.io.NullIOFactory())


@pytest.mark.files
def test_wrong_old_password_is_rejected(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(Exception):
        rotate_password(src, dst, "not-the-password", NEW_PASSWORD)
    assert not dst.exists()


@pytest.mark.files
def test_destination_must_not_exist(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    dst.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert dst.read_bytes() == b"existing"


@pytest.mark.files
def test_equal_passwords_rejected(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(ValueError):
        rotate_password(src, dst, OLD_PASSWORD, OLD_PASSWORD)
    assert not dst.exists()


@pytest.mark.files
def test_source_is_not_modified(tmp_path):
    src = testdata_path.joinpath("encrypted_2.7z")
    original = src.read_bytes()
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert src.read_bytes() == original


# ---------------------------------------------------------------------------
# Synthesized archives: solid, multi-folder, empty members, header encryption
# ---------------------------------------------------------------------------
def _make_solid_encrypted(target, workdir, password, header_encryption=False, filters=None):
    src = workdir.joinpath("src")
    src.mkdir()
    src.joinpath("a.txt").write_bytes(CANARY + b"|alpha")
    src.joinpath("b.txt").write_bytes(CANARY + b"|beta")
    src.joinpath("empty.bin").write_bytes(b"")
    sub = src.joinpath("sub")
    sub.mkdir()
    sub.joinpath("c.txt").write_bytes(CANARY + b"|gamma")
    with py7zr.SevenZipFile(
        target, "w", password=password, filters=filters, header_encryption=header_encryption
    ) as ar:
        ar.writeall(src, "src")


@pytest.mark.files
def test_solid_archive_with_empty_members(tmp_path):
    src = tmp_path.joinpath("src.7z")
    _make_solid_encrypted(src, tmp_path, OLD_PASSWORD)
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    layout = _solid_layout(dst, NEW_PASSWORD)
    assert layout["numfolders"] == 1
    assert layout["num_unpackstreams_folders"] == [4]  # 3 solid members + 1 empty
    names_new, hashes_new = _extract_hashes(dst, NEW_PASSWORD)
    names_src, hashes_src = _extract_hashes(src, OLD_PASSWORD)
    assert names_new == names_src
    assert hashes_new == hashes_src
    assert _attributes(src, OLD_PASSWORD) == _attributes(dst, NEW_PASSWORD)


@pytest.mark.files
def test_multi_folder_archive(tmp_path):
    # Two independent write sessions appended into one archive -> two folders.
    src = tmp_path.joinpath("src.7z")
    d1 = tmp_path.joinpath("d1")
    d1.mkdir()
    d1.joinpath("one.bin").write_bytes(CANARY + os.urandom(2048))
    with py7zr.SevenZipFile(src, "w", password=OLD_PASSWORD) as ar:
        ar.writeall(d1, "d1")
    d2 = tmp_path.joinpath("d2")
    d2.mkdir()
    d2.joinpath("two.bin").write_bytes(CANARY + os.urandom(2048))
    with py7zr.SevenZipFile(src, "a", password=OLD_PASSWORD) as ar:
        ar.writeall(d2, "d2")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    layout = _solid_layout(dst, NEW_PASSWORD)
    assert layout["numfolders"] == 2
    assert layout["packsizes"] == _solid_layout(src, OLD_PASSWORD)["packsizes"]
    for i in range(2):
        assert _inner_compressed_bytes(src, OLD_PASSWORD, i) == _inner_compressed_bytes(dst, NEW_PASSWORD, i)
    assert _extract_hashes(src, OLD_PASSWORD) == _extract_hashes(dst, NEW_PASSWORD)


@pytest.mark.files
def test_header_encryption_state_is_carried_over(tmp_path):
    src = tmp_path.joinpath("src.7z")
    _make_solid_encrypted(src, tmp_path, OLD_PASSWORD, header_encryption=True)
    with py7zr.SevenZipFile(src, "r", password=OLD_PASSWORD) as ar:
        assert ar.header.header_encryption is True
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    with py7zr.SevenZipFile(dst, "r", password=NEW_PASSWORD) as ar:
        # Still an encrypted header, not a plaintext one.
        assert ar.header.header_encryption is True
    raw = dst.read_bytes()
    # The next header must still be an encoded (0x17) header.
    import io as _io
    from py7zr.archiveinfo import SignatureHeader

    sig = SignatureHeader.retrieve(_io.BytesIO(raw))
    assert raw[32 + sig.nextheaderofs] == 0x17
    # Old password cannot even parse the encrypted header.
    with pytest.raises(py7zr.Bad7zFile):
        py7zr.SevenZipFile(_io.BytesIO(raw), password=OLD_PASSWORD)


@pytest.mark.files
def test_encrypted_header_gets_fresh_iv(tmp_path):
    src = tmp_path.joinpath("src.7z")
    _make_solid_encrypted(src, tmp_path, OLD_PASSWORD, header_encryption=True)
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    old_ivs, old_header_iv = _aes_ivs(src, OLD_PASSWORD)
    new_ivs, new_header_iv = _aes_ivs(dst, NEW_PASSWORD)
    assert old_header_iv is not None and new_header_iv is not None
    assert old_header_iv != new_header_iv
    assert all(a != b for a, b in zip(old_ivs, new_ivs))


@pytest.mark.files
def test_lzma_plus_aes_chain_roundtrip(tmp_path):
    # LZMA (not LZMA2) data folders plus an encrypted LZMA+AES header, mirroring
    # the coder shape found in encrypted_3.7z.
    src = tmp_path.joinpath("src.7z")
    filters = [{"id": FILTER_LZMA}, {"id": FILTER_CRYPTO_AES256_SHA256}]
    _make_solid_encrypted(src, tmp_path, OLD_PASSWORD, header_encryption=True, filters=filters)
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert _extract_hashes(src, OLD_PASSWORD) == _extract_hashes(dst, NEW_PASSWORD)
    assert _inner_compressed_bytes(src, OLD_PASSWORD, 0) == _inner_compressed_bytes(dst, NEW_PASSWORD, 0)


@pytest.mark.files
def test_packed_stream_crc_is_refreshed_and_validates(tmp_path):
    src = tmp_path.joinpath("src.7z")
    d = tmp_path.joinpath("d")
    d.mkdir()
    d.joinpath("a.bin").write_bytes(CANARY + os.urandom(5000))
    with py7zr.SevenZipFile(src, "w", password=OLD_PASSWORD) as ar:
        ar.writeall(d, "d")
    with py7zr.SevenZipFile(src, "r", password=OLD_PASSWORD) as ar:
        assert ar.header.main_streams.packinfo.digestdefined == [True]
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    with py7zr.SevenZipFile(dst, "r", password=NEW_PASSWORD) as ar:
        assert ar.header.main_streams.packinfo.digestdefined == [True]
        # The library's own packed-stream integrity check must pass.
        assert ar.test() is True


@pytest.mark.files
def test_archive_with_only_empty_members(tmp_path):
    # A folder whose declared output size is 0 still carries a 16-byte AES
    # packed stream; the rotation must drive the AES layer (proving the old
    # password) rather than skipping it.
    src = tmp_path.joinpath("src.7z")
    d = tmp_path.joinpath("d")
    d.mkdir()
    d.joinpath("e1").write_bytes(b"")
    d.joinpath("e2").write_bytes(b"")
    with py7zr.SevenZipFile(src, "w", password=OLD_PASSWORD, header_encryption=True) as ar:
        ar.writeall(d, "d")
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    with py7zr.SevenZipFile(dst, "r", password=NEW_PASSWORD) as ar:
        assert sorted(ar.namelist()) == ["d", "d/e1", "d/e2"]
        assert ar.header.header_encryption is True
    # A wrong old password must still be rejected with no destination left.
    bad_dst = tmp_path.joinpath("bad.7z")
    with pytest.raises(Exception):
        rotate_password(src, bad_dst, "wrong", NEW_PASSWORD)
    assert not bad_dst.exists()


@pytest.mark.files
def test_raw_header_shape_is_preserved(tmp_path):
    src = tmp_path.joinpath("src.7z")
    d = tmp_path.joinpath("d")
    d.mkdir()
    d.joinpath("a.bin").write_bytes(CANARY)
    archive = py7zr.SevenZipFile(src, "w", password=OLD_PASSWORD)
    archive.set_encoded_header_mode(False)  # raw, un-encoded next header
    archive.writeall(d, "d")
    archive.close()
    import io as _io
    from py7zr.archiveinfo import SignatureHeader

    raw = src.read_bytes()
    sig = SignatureHeader.retrieve(_io.BytesIO(raw))
    assert raw[32 + sig.nextheaderofs] == 0x01
    dst = tmp_path.joinpath("rotated.7z")
    rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    new_raw = dst.read_bytes()
    new_sig = SignatureHeader.retrieve(_io.BytesIO(new_raw))
    # The raw header must not be upgraded to an encoded one.
    assert new_raw[32 + new_sig.nextheaderofs] == 0x01
    assert _extract_hashes(dst, NEW_PASSWORD) == _extract_hashes(src, OLD_PASSWORD)


@pytest.mark.files
def test_unencrypted_archive_is_rejected(tmp_path):
    plain = tmp_path.joinpath("plain.7z")
    with py7zr.SevenZipFile(plain, "w") as ar:
        ar.writestr(b"hello", "hello.txt")
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(py7zr.UnsupportedCompressionMethodError):
        rotate_password(plain, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert not dst.exists()


# ---------------------------------------------------------------------------
# Failure isolation: truncation and CRC corruption
# ---------------------------------------------------------------------------
def _make_encrypted_copy(tmp_path, name="src.7z", header_encryption=False):
    src = tmp_path.joinpath(name)
    _make_solid_encrypted(src, tmp_path, OLD_PASSWORD, header_encryption=header_encryption)
    return src


@pytest.mark.files
def test_truncated_source_fails_and_leaves_no_destination(tmp_path):
    src = _make_encrypted_copy(tmp_path)
    truncated = tmp_path.joinpath("truncated.7z")
    raw = src.read_bytes()
    truncated.write_bytes(raw[: len(raw) // 2])
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(Exception):
        rotate_password(truncated, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert not dst.exists()
    assert src.read_bytes() == raw


@pytest.mark.files
def test_crc_corrupted_source_fails_and_leaves_no_destination(tmp_path):
    src = _make_encrypted_copy(tmp_path)
    corrupted = tmp_path.joinpath("corrupted.7z")
    raw = bytearray(src.read_bytes())
    # Flip a byte inside the packed payload (after the 32-byte signature header).
    payload_index = 64
    raw[payload_index] ^= 0xFF
    corrupted.write_bytes(bytes(raw))
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(Exception):
        rotate_password(corrupted, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert not dst.exists()
    # The corrupted source itself must fail the library content check.
    with pytest.raises(Exception):
        with py7zr.SevenZipFile(corrupted, "r", password=OLD_PASSWORD) as ar:
            ar.extractall(factory=py7zr.io.NullIOFactory())


@pytest.mark.files
def test_failure_does_not_leave_temporary_file(tmp_path):
    src = _make_encrypted_copy(tmp_path)
    corrupted = tmp_path.joinpath("corrupted.7z")
    raw = bytearray(src.read_bytes())
    raw[80] ^= 0xFF
    corrupted.write_bytes(bytes(raw))
    before = set(p.name for p in tmp_path.iterdir())
    with pytest.raises(Exception):
        rotate_password(corrupted, tmp_path.joinpath("rotated.7z"), OLD_PASSWORD, NEW_PASSWORD)
    after = set(p.name for p in tmp_path.iterdir())
    leftovers = [name for name in after - before if "rotating" in name or name == "rotated.7z"]
    assert leftovers == []


@pytest.mark.files
def test_wrong_password_on_corruptable_fixture(tmp_path):
    # encrypted_1 has content CRCs; a wrong password must surface as an error
    # rather than producing a rotated archive.
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    with pytest.raises(Exception):
        rotate_password(src, dst, "wrong", NEW_PASSWORD)
    assert not dst.exists()


# ---------------------------------------------------------------------------
# No plaintext on disk
# ---------------------------------------------------------------------------
@pytest.mark.files
def test_no_plaintext_or_intermediate_files_on_disk(tmp_path):
    workdir = tmp_path.joinpath("work")
    workdir.mkdir()
    src = workdir.joinpath("src.7z")
    _make_solid_encrypted(src, workdir, OLD_PASSWORD, header_encryption=True)
    audit_dir = tmp_path.joinpath("audit")
    audit_dir.mkdir()
    dst = workdir.joinpath("rotated.7z")
    before = set(p.name for p in workdir.iterdir())
    with _DiskWriteAudit(audit_dir) as audit:
        rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    after = set(p.name for p in workdir.iterdir())
    # Only the destination archive may be created inside the working directory.
    assert after - before == {"rotated.7z"}
    # Every writable open() targeted the destination temp file inside the
    # working directory, never a second spill file elsewhere.
    for opened_name in audit.writable_paths():
        opened = pathlib.Path(opened_name)
        assert opened.resolve().parent == workdir.resolve(), audit.writable_paths()    # The destination archive itself must not contain the plaintext canary.
    blob = dst.read_bytes()
    assert CANARY not in blob
    # Sanity: the canary really is the member plaintext after extraction.
    contents = _extract_to_memory(dst, NEW_PASSWORD)
    assert any(CANARY in value for value in contents.values())


# ---------------------------------------------------------------------------
# Memory bound on a large incompressible archive
# ---------------------------------------------------------------------------
@pytest.mark.files
@pytest.mark.slow
def test_memory_peak_increment_under_24mib(tmp_path):
    member_size = 64 * 1024 * 1024
    num_members = 2  # within the "at most 16 members" budget
    src = tmp_path.joinpath("big.7z")
    workdir = tmp_path.joinpath("bigsrc")
    workdir.mkdir()
    for i in range(num_members):
        # Incompressible pseudo-random content, written in chunks.
        path = workdir.joinpath(f"member_{i}.bin")
        with path.open("wb") as fp:
            fp.write(os.urandom(member_size))
    with py7zr.SevenZipFile(src, "w", password=OLD_PASSWORD) as ar:
        ar.writeall(workdir, "bigsrc")
    dst = tmp_path.joinpath("big-rotated.7z")

    # Peak *increment* measured from immediately before the call.  Input
    # construction and imports above are deliberately excluded; the baseline
    # current allocation is recorded first, then the peak reached during the
    # call is compared against it.
    tracemalloc.start()
    baseline_current, _baseline_peak = tracemalloc.get_traced_memory()
    try:
        rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    peak_increment = peak - baseline_current
    assert peak_increment < 24 * 1024 * 1024, (
        f"rotation peak increment {peak_increment} bytes exceeds 24 MiB"
    )
    # The large archive is accepted and its content survives the rotation.
    names_src, hashes_src = _extract_hashes(src, OLD_PASSWORD)
    names_dst, hashes_dst = _extract_hashes(dst, NEW_PASSWORD)
    assert (names_src, hashes_src) == (names_dst, hashes_dst)


# ---------------------------------------------------------------------------
# File-like source object
# ---------------------------------------------------------------------------
@pytest.mark.files
def test_rotate_from_open_binary_file(tmp_path):
    src = testdata_path.joinpath("encrypted_1.7z")
    dst = tmp_path.joinpath("rotated.7z")
    with open(src, "rb") as fp:
        rotate_password(fp, dst, OLD_PASSWORD, NEW_PASSWORD)
    assert _extract_hashes(dst, NEW_PASSWORD)[1] == _extract_hashes(src, OLD_PASSWORD)[1]
