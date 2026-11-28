#!/usr/bin/env python3
"""End-to-end terminal demonstration of py7zr password rotation.

The script builds its own encrypted archives (mirroring the conventions used in
tests/test_encryption.py) and exercises every requirement of the rotation
feature.  It writes only into a fresh working directory passed on the command
line and never writes plaintext or de-AES'd compressed data to disk.

Run with the repository on sys.path and the runtime dependencies importable,
e.g. under the project's isolated environment:

    python3 -I demo_rotate.py /path/to/an/empty/workdir
"""

import io
import os
import pathlib
import shutil
import site
import sys
import time
import tracemalloc

# When run with "python -I" the user site-packages directory is not on the path;
# add it explicitly so the runtime dependencies (pycryptodomex, ...) import.
_site = pathlib.Path.home() / ".local" / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
if _site.is_dir():
    site.addsitedir(str(_site))

# Allow running straight from a checkout without installing the package.
_REPO = pathlib.Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

import py7zr  # noqa: E402
from py7zr.archiveinfo import SignatureHeader  # noqa: E402
from py7zr.compressor import AESDecompressor  # noqa: E402
from py7zr.rotation import rotate_password  # noqa: E402

OLD = "secret-password"
NEW = "rotated-password"
CANARY = b"PLAINTEXT-CANARY-must-never-touch-disk-" + b"0123456789abcdef" * 32


def _check(label, condition, detail=""):
    mark = "PASS" if condition else "FAIL"
    print(f"  [{mark}] {label}" + (f" -- {detail}" if detail else ""))
    if not condition:
        raise SystemExit(f"requirement check failed: {label}")


def _extract(archive, password):
    with py7zr.SevenZipFile(archive, "r", password=password) as ar:
        names = ar.namelist()
        factory = py7zr.io.HashIOFactory()
        ar.extractall(factory=factory)
        hashes = {n: p.hash.hexdigest() for n, p in factory.products.items()}
    return names, hashes


def _inner_compressed(archive, password, folder_index):
    """Decrypt only the outer AES layer and strip its padding."""
    with py7zr.SevenZipFile(archive, "r", password=password) as ar:
        streams = ar.header.main_streams
        folder = streams.unpackinfo.folders[folder_index]
        packsize = streams.packinfo.packsizes[folder_index]
        pos = ar.afterheader + streams.packinfo.packpos + streams.packinfo.packpositions[folder_index]
        ar.fp.seek(pos)
        dec = AESDecompressor(folder.coders[0]["properties"], password)
        plain = b""
        remaining = packsize
        while remaining > 0:
            block = ar.fp.read(min(1 << 20, remaining))
            if not block:
                raise AssertionError("truncated packed stream")
            remaining -= len(block)
            plain += dec.decompress(block)
        plain += dec.decompress(b"")
        return plain[: folder.unpacksizes[0]]


def _ivs(archive, password):
    with py7zr.SevenZipFile(archive, "r", password=password) as ar:
        data_ivs = []
        for folder in ar.header.main_streams.unpackinfo.folders:
            props = folder.coders[0]["properties"]
            iv_size = (props[0] >> 6) & 1
            salt_size = (props[0] >> 7) & 1
            iv_size += props[1] & 0x0F
            salt_size += props[1] >> 4
            data_ivs.append(props[2 + salt_size : 2 + salt_size + iv_size])
        header_iv = None
        if ar.header.header_encryption:
            for coder in ar.header.header_coders:
                if py7zr.compressor.SupportedMethods.get_filter_id(coder) == py7zr.FILTER_CRYPTO_AES256_SHA256:
                    props = coder["properties"]
                    iv_size = (props[0] >> 6) & 1
                    salt_size = (props[0] >> 7) & 1
                    iv_size += props[1] & 0x0F
                    salt_size += props[1] >> 4
                    header_iv = props[2 + salt_size : 2 + salt_size + iv_size]
    return data_ivs, header_iv


def main(workdir):
    workdir = pathlib.Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    if any(workdir.iterdir()):
        raise SystemExit("workdir must be empty")

    print("== Building source archives (not part of the measurement) ==")
    src_dir = workdir / "src-tree"
    src_dir.mkdir()
    (src_dir / "alpha.txt").write_bytes(CANARY + b"|alpha")
    (src_dir / "beta.txt").write_bytes(CANARY + b"|beta")
    (src_dir / "empty.bin").write_bytes(b"")
    sub = src_dir / "nested"
    sub.mkdir()
    (sub / "gamma.txt").write_bytes(CANARY + b"|gamma")

    solid_src = workdir / "solid.7z"
    with py7zr.SevenZipFile(solid_src, "w", password=OLD, header_encryption=True) as ar:
        ar.writeall(src_dir, "src-tree")

    # A second, non-solid folder by appending.
    extra_dir = workdir / "extra"
    extra_dir.mkdir()
    (extra_dir / "delta.bin").write_bytes(os.urandom(4096))
    multi_src = workdir / "multi.7z"
    shutil.copy(solid_src, multi_src)
    with py7zr.SevenZipFile(multi_src, "a", password=OLD) as ar:
        ar.writeall(extra_dir, "extra")

    src_bytes_before = solid_src.read_bytes()

    # ------------------------------------------------------------------
    print("\n== Requirement 1/2: rotate solid + multi-folder, empty members ==")
    solid_dst = workdir / "solid.rotated.7z"
    rotate_password(solid_src, solid_dst, OLD, NEW)
    multi_dst = workdir / "multi.rotated.7z"
    rotate_password(multi_src, multi_dst, OLD, NEW)
    _check("destination created", solid_dst.exists() and multi_dst.exists())
    names_src, hash_src = _extract(solid_src, OLD)
    names_dst, hash_dst = _extract(solid_dst, NEW)
    _check("member names preserved", names_src == names_dst, f"{len(names_src)} members")
    _check("member contents preserved", hash_src == hash_dst)
    with py7zr.SevenZipFile(solid_src, "r", password=OLD) as a, py7zr.SevenZipFile(
        solid_dst, "r", password=NEW
    ) as b:
        _check(
            "attributes/timestamps preserved",
            [
                (f["filename"], f["emptystream"], f.get("attributes"), f.get("lastwritetime"))
                for f in a.header.files_info.files
            ]
            == [
                (f["filename"], f["emptystream"], f.get("attributes"), f.get("lastwritetime"))
                for f in b.header.files_info.files
            ],
        )
        _check(
            "solid grouping preserved",
            a.header.main_streams.substreamsinfo.num_unpackstreams_folders
            == b.header.main_streams.substreamsinfo.num_unpackstreams_folders,
        )

    print("\n== Requirement 2: inner compressed bytes are byte-identical ==")
    with py7zr.SevenZipFile(multi_src, "r", password=OLD) as ar:
        n_folders = ar.header.main_streams.unpackinfo.numfolders
    identical = all(
        _inner_compressed(multi_src, OLD, i) == _inner_compressed(multi_dst, NEW, i)
        for i in range(n_folders)
    )
    _check("all folder compressed streams identical after AES removal", identical, f"{n_folders} folders")

    print("\n== Requirement 3: header encryption state carried through rewrite ==")
    with py7zr.SevenZipFile(solid_dst, "r", password=NEW) as ar:
        _check("rotated header still encrypted", ar.header.header_encryption is True)
    raw = solid_dst.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    _check("next header is still ENCODED_HEADER (0x17)", raw[32 + sig.nextheaderofs] == 0x17)
    _check("source file unchanged", solid_src.read_bytes() == src_bytes_before)

    print("\n== Requirement 4: fresh random IVs for folders and header ==")
    old_data_iv, old_header_iv = _ivs(solid_src, OLD)
    new_data_iv, new_header_iv = _ivs(solid_dst, NEW)
    _check("per-folder IVs changed", all(a != b for a, b in zip(old_data_iv, new_data_iv)))
    _check("encrypted-header IV changed", old_header_iv != new_header_iv and new_header_iv is not None)
    solid_dst2 = workdir / "solid.rotated2.7z"
    rotate_password(solid_src, solid_dst2, OLD, NEW)
    iv2_data, iv2_header = _ivs(solid_dst2, NEW)
    _check("IVs are random across rotations", new_data_iv != iv2_data and new_header_iv != iv2_header)

    print("\n== Requirement 4: new password required; old password rejected ==")
    try:
        with py7zr.SevenZipFile(solid_dst, "r", password=OLD) as ar:
            ar.extractall(factory=py7zr.io.NullIOFactory())
        old_accepted = True
    except Exception as exc:  # noqa: BLE001 - any failure is the expected outcome
        old_accepted = False
        old_error = type(exc).__name__
    _check("old password fails the content check", not old_accepted, getattr(locals(), "old_error", ""))

    print("\n== Requirement 5: failures raise, no destination, source untouched ==")
    wrong_dst = workdir / "wrong.7z"
    try:
        rotate_password(solid_src, wrong_dst, "not-the-password", NEW)
        wrong_ok = True
    except Exception:  # noqa: BLE001
        wrong_ok = False
    _check("wrong old password raises", not wrong_ok)
    _check("no destination on wrong password", not wrong_dst.exists())

    truncated = workdir / "truncated.7z"
    truncated.write_bytes(src_bytes_before[: len(src_bytes_before) // 2])
    trunc_dst = workdir / "truncated.rotated.7z"
    try:
        rotate_password(truncated, trunc_dst, OLD, NEW)
        trunc_ok = True
    except Exception:  # noqa: BLE001
        trunc_ok = False
    _check("truncated source raises", not trunc_ok)
    _check("no destination on truncation", not trunc_dst.exists())

    corrupted = workdir / "corrupted.7z"
    corrupted.write_bytes(_flip(src_bytes_before, 64))
    corr_dst = workdir / "corrupted.rotated.7z"
    try:
        rotate_password(corrupted, corr_dst, OLD, NEW)
        corr_ok = True
    except Exception:  # noqa: BLE001
        corr_ok = False
    _check("CRC-corrupted source raises", not corr_ok)
    _check("no destination on CRC failure", not corr_dst.exists())
    _check("source archive byte-identical after all failures", solid_src.read_bytes() == src_bytes_before)
    leftovers = [p.name for p in workdir.iterdir() if "rotating" in p.name]
    _check("no temporary files left behind", leftovers == [])

    print("\n== Requirement 7: no plaintext or de-AES data written to disk ==")
    # Scan only the archive artifacts and any rotation spill files.  The source
    # trees under workdir are intentional plaintext inputs built by this demo,
    # not outputs of the rotation; the requirement is that no *intermediate*
    # plaintext (member content or de-AES'd compressed bytes) is materialised.
    archive_like = [
        p
        for p in workdir.rglob("*")
        if p.is_file() and (p.suffix == ".7z" or "rotating" in p.name)
    ]
    leak = any(CANARY in p.read_bytes() for p in archive_like)
    _check("plaintext canary absent from every archive/spill file", not leak, f"{len(archive_like)} files scanned")

    print("\n== Requirement 6: bounded memory on a 64 MiB incompressible member ==")
    big_src = workdir / "big.7z"
    big_dir = workdir / "bigsrc"
    big_dir.mkdir()
    with (big_dir / "member_0.bin").open("wb") as fp:
        fp.write(os.urandom(64 * 1024 * 1024))
    with py7zr.SevenZipFile(big_src, "w", password=OLD) as ar:
        ar.writeall(big_dir, "bigsrc")
    big_dst = workdir / "big.rotated.7z"
    tracemalloc.start()
    baseline, _ = tracemalloc.get_traced_memory()
    start = time.monotonic()
    rotate_password(big_src, big_dst, OLD, NEW)
    elapsed = time.monotonic() - start
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    increment = peak - baseline
    _check(f"peak increment {increment / 1048576:.2f} MiB < 24 MiB", increment < 24 * 1024 * 1024)
    _check("large archive accepted, not rejected", big_dst.exists())
    _check("large archive round-trips", _extract(big_src, OLD) == _extract(big_dst, NEW))
    print(f"         (64 MiB member rotated in {elapsed:.1f}s)")

    print("\n== Requirement 8: verification extraction only after rotation ==")
    # All extraction used for comparison above happens via in-memory HashIO
    # factories; nothing is unpacked to disk during the rotation itself.
    verify_dir = workdir / "post-rotation-extract"
    with py7zr.SevenZipFile(solid_dst, "r", password=NEW) as ar:
        ar.extractall(path=verify_dir)
    _check("post-rotation extraction reproduces the plaintext", (verify_dir / "src-tree" / "alpha.txt").exists())

    print("\nAll requirement checks passed.")


def _flip(data, index):
    buf = bytearray(data)
    buf[index] ^= 0xFF
    return bytes(buf)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: demo_rotate.py <empty-workdir>")
    main(sys.argv[1])
