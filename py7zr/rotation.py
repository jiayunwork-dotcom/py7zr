#!/usr/bin/python -u
#
# p7zr library
#
# Copyright (c) 2024 Hiroshi Miura <miurahr@linux.com>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
"""Password rotation for 7z archives.

The rotation never re-runs a content compressor.  Each data folder is expected
to be a single-input/single-output coder chain whose outermost coder is 7zAES.
The AES layer is the only layer that is touched:

1. The whole packed stream is decoded through the existing folder chain while
   every substream CRC is checked.  This proves the old password and the
   integrity of the archive before anything is written.  Packed-stream CRCs,
   when present, are checked on the same read for free.
2. The packed stream is read a second time and only the outer AES coder is
   applied in reverse (decrypt) and then forward again with a fresh random IV
   and the new password (encrypt).  The compressed bytes produced by the inner
   content coders are streamed straight between the two AES objects in fixed
   size chunks; they are never accumulated and never touch a disk file.

How verification and re-encryption cooperate -- the design tradeoffs
--------------------------------------------------------------------
*Two passes, deliberately separate.*  A tempting single-pass design would
decrypt each block, check its CRC and immediately re-encrypt it.  That reads
the packed data only once, but a CRC failure can surface *after* part of the
new archive has already been written.  Recovering then means deleting a
half-written destination and carefully rewinding state.  The two-pass design
instead makes verification a pure read-only precondition: no destination file
is opened until every folder has decoded cleanly with the old password, so a
wrong password, a truncated source or a CRC mismatch cannot produce any output
at all (failure isolation).  The destination is additionally written to a
sibling temporary file and atomically renamed only on success.

*Repeated reads, not repeated decoding.*  The price of the split is one extra
sequential read of the packed bytes and one extra AES *decrypt* per folder.
The expensive inner content decompressors (LZMA/LZMA2 dictionaries, BCJ, ...)
run exactly once, during verification; the second pass never invokes them.
Both extra operations are O(n) and stream in fixed size chunks, so the extra
cost is bounded I/O and cheap symmetric crypto rather than another full
decompress/compress cycle.  The content compressor is never run in the
encoding direction, which is what guarantees byte-identical compressed streams.

*Bounded memory.*  Verification decoders are local objects (not cached on the
folder) and are garbage collected before the second pass starts, so the large
LZMA dictionary is not resident at the same time as the AES machinery.  AES
working buffers and the header LZMA dictionary use small explicit sizes because
CBC only needs block alignment and a header is tiny metadata; the writing
default's 16 MiB dictionary would otherwise dominate the peak for no benefit.

*No plaintext on disk.*  Member plaintext only exists transiently inside the
verification decoder and is sent to a null sink for CRC checking; the
compressed plaintext that flows between the AES decryptor and encryptor lives
in memory only, one chunk at a time, and is written nowhere except the
encrypted destination stream.
"""

from __future__ import annotations

import contextlib
import gc
import os
import pathlib
from typing import Any, BinaryIO

from py7zr.archiveinfo import Folder, Header
from py7zr.compressor import (
    AESCompressor,
    AESDecompressor,
    SevenZipDecompressor,
    SupportedMethods,
)
from py7zr.exceptions import (
    Bad7zFile,
    CrcError,
    UnsupportedCompressionMethodError,
)
from py7zr.helpers import calculate_crc32
from py7zr.io import NullIO
from py7zr.properties import (
    FILTER_CRYPTO_AES256_SHA256,
    FILTER_LZMA,
    FILTER_LZMA2,
    MAGIC_7Z,
    get_default_blocksize,
)

# Chunks flowing through the AES decrypt/encrypt pair.  Small enough to keep the
# resident plaintext bound tight, large enough to keep per-call overhead low.
_ROTATION_CHUNK_SIZE = 1 << 20  # 1 MiB

# The archive header is small metadata (names, attributes, stream info), never
# member content.  A 16 MiB LZMA dictionary -- the library's writing default --
# would make the header compressor alone allocate ~185 MiB of traced memory even
# for a 133-byte header.  Cap the dictionary to a size that comfortably covers
# any realistic header while keeping the rotation's memory peak bounded.
_ROTATION_HEADER_DICT_SIZE = 1 << 16  # 64 KiB

# AES-CBC only needs 16-byte block alignment, so its working buffer does not
# need the library's 1 MiB default.  A small buffer keeps the decrypt/encrypt
# pair's resident footprint to a few tens of KiB per folder.
_ROTATION_AES_BLOCKSIZE = 1 << 16  # 64 KiB


def _bounded_header_filters(header: Header) -> list[dict[str, Any]] | None:
    """Build compressor filters for rewriting the header with a bounded LZMA
    dictionary.

    The coder chain (method identities and their order, including the 7zAES
    stage and its parameters) is reproduced from the source header; only the
    LZMA/LZMA2 dictionary is capped.  Header compression ratio on a few hundred
    bytes of metadata is unaffected in practice, while the encoder's footprint
    drops by two orders of magnitude.
    """
    filters = header._header_filters()
    if filters is None:
        return None
    bounded: list[dict[str, Any]] = []
    for spec in filters:
        if spec["id"] in (FILTER_LZMA, FILTER_LZMA2):
            spec = dict(spec)
            # Drop the writing preset (which would re-impose the large default
            # dictionary) and pin an explicit small dictionary instead.
            spec.pop("preset", None)
            spec["dict_size"] = _ROTATION_HEADER_DICT_SIZE
        bounded.append(spec)
    return bounded


class _CrcReader:
    """File-like wrapper that CRCs every byte read from the underlying stream.

    It only implements what the folder decompressor needs (read/seek/tell) and
    lets the verification pass validate packed-stream CRCs without a third
    scan of the source file.
    """

    def __init__(self, fp: BinaryIO):
        self._fp = fp
        self.digest = 0

    def read(self, size: int = -1) -> bytes:
        data = self._fp.read(size)
        self.digest = calculate_crc32(data, self.digest)
        return data

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._fp.seek(offset, whence)

    def tell(self) -> int:
        return self._fp.tell()


def _validate_rotation_shape(folders: list[Folder]) -> None:
    """Reject folders the rotation cannot handle without recompressing."""
    if not folders:
        raise UnsupportedCompressionMethodError(None, "archive has no data folder to re-encrypt")
    for folder in folders:
        if not folder.coders:
            raise UnsupportedCompressionMethodError(None, "folder without coder cannot be re-encrypted")
        if any(c.get("numinstreams", 1) != 1 or c.get("numoutstreams", 1) != 1 for c in folder.coders):
            raise UnsupportedCompressionMethodError(
                folder.coders, "password rotation only supports single input/single output coder chains"
            )
        outer = folder.coders[0]
        filter_id = SupportedMethods.get_filter_id(outer)
        if filter_id != FILTER_CRYPTO_AES256_SHA256:
            raise UnsupportedCompressionMethodError(
                outer,
                "password rotation requires the outermost folder coder to be 7zAES; "
                "archives without per-folder encryption cannot be re-encrypted",
            )
        if not outer.get("properties"):
            raise Bad7zFile("7zAES coder without properties")


def _folder_pack_position(header: Header, folder_index: int) -> int:
    """Absolute offset of a folder's packed stream in the source file."""
    packinfo = header.main_streams.packinfo
    return packinfo.packpos + packinfo.packpositions[folder_index]


def _verify_folder(
    archive: SevenZipFile,
    folder: Folder,
    folder_index: int,
    old_password: str,
) -> None:
    """Decode one folder with the old password and check every known CRC.

    Raises on wrong password, truncation or CRC mismatch.  No destination file
    exists yet when this runs, so any failure leaves the filesystem untouched.
    """
    header = archive.header
    streams = header.main_streams
    packsize = streams.packinfo.packsizes[folder_index]
    subinfo = streams.substreamsinfo
    # Substream layout for this folder.
    num_substreams = subinfo.num_unpackstreams_folders[folder_index]
    if num_substreams == 1 and folder.digestdefined and folder.crc is not None:
        # Single-substream folder: the CRC lives on the folder itself and the
        # substreams table reuses it (see SubstreamsInfo._read).
        sizes = [folder.get_unpack_size()]
        expected = [folder.crc]
        defined = [True]
    else:
        base = sum(subinfo.num_unpackstreams_folders[:folder_index])
        if subinfo.unpacksizes is None:
            # No explicit SIZE property: each folder holds a single substream
            # whose size is the folder's full unpack size.
            sizes = [folder.get_unpack_size()]
        else:
            sizes = list(subinfo.unpacksizes[base : base + num_substreams])
        expected = list(subinfo.digests[base : base + num_substreams])
        defined = list(subinfo.digestsdefined[base : base + num_substreams])
    if not any(defined):
        # Without a content CRC a wrong password cannot be told apart from the
        # real data, which violates the failure-detection requirements.
        raise UnsupportedCompressionMethodError(
            folder.coders, "folder has no content CRC to validate the old password against"
        )

    reader = _CrcReader(archive.fp)
    stream_start = archive.afterheader + _folder_pack_position(header, folder_index)
    stream_end = stream_start + packsize
    reader.seek(stream_start)
    total_unpack_size = folder.get_unpack_size()
    # Build the decoder as a local object instead of going through
    # Folder.get_decompressor(): the latter caches it on the folder, and the
    # cached LZMA dictionary (tens of MiB) would stay resident through the
    # second pass and blow the memory budget on large incompressible members.
    decompressor = SevenZipDecompressor(
        folder.coders,
        packsize,
        folder.unpacksizes,
        folder.crc,
        old_password,
        blocksize=_ROTATION_AES_BLOCKSIZE,
    )
    block_size = get_default_blocksize()
    # Running per-substream CRC state.  Decoded output is split into the
    # declared substreams as it streams out, so nothing is buffered.
    sub_index = 0
    sub_remaining = sizes[0] if sizes else 0
    sub_crc = 0
    produced = 0
    try:
        sink = NullIO()
        # Drive the decoder until the whole packed stream is read.  Basing the
        # loop on the absolute end offset (rather than the decoder's internal
        # consumed counter, which is not updated when the inner LZMA stage
        # raises on end-of-stream) means a folder made only of empty members
        # still runs the AES layer, which is what proves the old password then.
        while reader.tell() < stream_end:
            position_before = reader.tell()
            if produced < total_unpack_size:
                try:
                    chunk = decompressor.decompress(reader, block_size)
                except EOFError:
                    # A folder whose declared output size is 0 (only empty
                    # members) makes the inner LZMA stage signal end-of-stream
                    # immediately.  That EOFError is normal completion for an
                    # empty payload; the AES layer still had to decrypt the whole
                    # packed stream to reach it, so the old password has been
                    # exercised.  A genuinely short stream fails the progress
                    # check below instead.
                    if total_unpack_size != 0:
                        raise
                    chunk = b""
            else:
                # Declared payload fully produced; remaining packed bytes are
                # AES padding.  Read them directly so the packed-stream CRC
                # covers every ciphertext byte without driving a decoder past
                # its declared output size (which raises EOFError).
                chunk = b""
                reader.read(min(stream_end - reader.tell(), block_size))
            if reader.tell() == position_before:
                raise Bad7zFile(
                    "truncated or corrupted archive: folder %d packed stream made no progress" % folder_index
                )
            if not chunk:
                continue
            sink.write(chunk)
            produced += len(chunk)
            chunk_left = len(chunk)
            chunk_view = memoryview(chunk)
            while chunk_left > 0:
                if sub_remaining == 0:
                    # A substream boundary: verify the one just completed.
                    if sub_index < len(defined) and defined[sub_index] and sub_crc != expected[sub_index]:
                        raise CrcError(expected[sub_index], sub_crc, None)
                    sub_index += 1
                    sub_remaining = sizes[sub_index] if sub_index < len(sizes) else 0
                    sub_crc = 0
                    continue
                take = min(chunk_left, sub_remaining)
                sub_crc = calculate_crc32(bytes(chunk_view[:take]), sub_crc)
                chunk_view = chunk_view[take:]
                chunk_left -= take
                sub_remaining -= take
        # Verify the final substream (and any zero-size ones, which never took a
        # byte through the splitting loop).
        while sub_index < len(sizes):
            if defined[sub_index] and sub_crc != expected[sub_index]:
                raise CrcError(expected[sub_index], sub_crc, None)
            sub_index += 1
            sub_remaining = sizes[sub_index] if sub_index < len(sizes) else 0
            sub_crc = 0
        # The decoded payload must match the declared size; a mismatch means the
        # old password produced garbage rather than the real content.
        if produced != total_unpack_size:
            raise CrcError(total_unpack_size, produced, None)
        # Folder-level CRC (covers the whole decoded stream).
        if folder.crc is not None and not decompressor.check_crc():
            raise CrcError(folder.crc, decompressor.digest, None)
        # Packed-stream CRC from PackInfo, when the archive stored one.  The
        # digest-defined vector is indexed per packed stream, while the CRC list
        # only contains entries for streams whose flag was set, so a dedicated
        # cursor is needed rather than the folder index.
        packinfo = streams.packinfo
        if folder_index < len(packinfo.digestdefined) and packinfo.digestdefined[folder_index]:
            stored_index = sum(1 for flag in packinfo.digestdefined[:folder_index] if flag)
            if reader.digest != packinfo.crcs[stored_index]:
                raise CrcError(packinfo.crcs[stored_index], reader.digest, None)
    finally:
        # Release the (possibly multi-MiB) decoder state immediately.
        del decompressor


def _reencrypt_folder(
    src_fp: BinaryIO,
    dst_fp: BinaryIO,
    folder: Folder,
    absolute_pack_offset: int,
    packsize: int,
    old_password: str,
    new_password: str,
) -> tuple[int, int]:
    """Replace the AES layer of one folder.

    Streams packed bytes -> AES decrypt (old key) -> AES encrypt (new key) ->
    destination, in fixed size chunks.  Returns the new packed size and the CRC
    of the new packed stream.  Nothing decrypted here is buffered beyond one
    chunk or written anywhere except ``dst_fp``.
    """
    aes_coder = folder.coders[0]
    decryptor = AESDecompressor(aes_coder["properties"], old_password, blocksize=_ROTATION_AES_BLOCKSIZE)
    encryptor = AESCompressor(new_password, blocksize=_ROTATION_AES_BLOCKSIZE)
    # Publish the freshly generated IV (and any salt) back into the folder so
    # the rewritten header carries the new encryption parameters.
    aes_coder["properties"] = encryptor.encode_filter_properties()

    src_fp.seek(absolute_pack_offset)
    digest = 0
    new_packsize = 0
    remaining = packsize

    def _forward(plain: bytes) -> None:
        nonlocal digest, new_packsize
        if not plain:
            return
        encrypted = encryptor.compress(plain)
        if encrypted:
            dst_fp.write(encrypted)
            digest = calculate_crc32(encrypted, digest)
            new_packsize += len(encrypted)

    while remaining > 0:
        data = src_fp.read(min(_ROTATION_CHUNK_SIZE, remaining))
        if not data:
            raise Bad7zFile("truncated archive: packed stream ended early")
        remaining -= len(data)
        _forward(decryptor.decompress(data))
    # Drain any bytes the AES decompressor held back for block alignment.
    _forward(decryptor.decompress(b""))
    tail = encryptor.flush()
    if tail:
        dst_fp.write(tail)
        digest = calculate_crc32(tail, digest)
        new_packsize += len(tail)
    return new_packsize, digest


def _reencrypt_header(
    header: Header,
    dst_fp: BinaryIO,
    afterheader: int,
    new_password: str,
) -> tuple[int, int, int]:
    """Re-serialize the header, re-encrypting an encrypted header folder.

    A fresh AES IV is generated by the compressor itself.  The header content
    (member names, attributes, stream info) is serialized from the parsed
    objects, so names/properties/solid grouping are preserved verbatim while
    the encryption parameters are renewed.
    """
    header.password = new_password
    if not header.header_encoded:
        # The source stored a raw (un-encoded) header.  Keep that exact shape
        # instead of silently upgrading it to an encoded header folder.
        header_pos, header_len, header_crc = header.write(
            dst_fp, afterheader, encoded=False, encrypted=False
        )
        return header_pos, header_len, header_crc
    # Reproduce the source header's coder chain but with a bounded LZMA
    # dictionary, so rewriting a small metadata header never allocates the
    # writing default's 16 MiB encoder dictionary.
    bounded_filters = _bounded_header_filters(header)
    if header.header_encryption and header.header_coders is not None:
        # The exact coder chain read from the source header is rebuilt with a
        # fresh AES compressor, so the encrypted header gets a new random IV
        # while keeping its original shape (e.g. LZMA + 7zAES).
        if bounded_filters is None:  # pragma: no cover - guarded at read time
            raise UnsupportedCompressionMethodError(header.header_coders, "cannot reproduce encrypted header chain")
        header_pos, header_len, header_crc = header.write(
            dst_fp, afterheader, encoded=True, encrypted=True, filters=bounded_filters
        )
    else:
        # Encoded-but-not-encrypted header: keep the same shape.
        if bounded_filters is not None:
            header_pos, header_len, header_crc = header.write(
                dst_fp, afterheader, encoded=True, encrypted=False, filters=bounded_filters
            )
        else:
            header_pos, header_len, header_crc = header.write(
                dst_fp, afterheader, encoded=True, encrypted=False
            )
    return header_pos, header_len, header_crc


def rotate_password(
    src: str | os.PathLike[str] | BinaryIO,
    dst: str | os.PathLike[str],
    old_password: str,
    new_password: str,
) -> None:
    """Rotate the password of an encrypted 7z archive.

    :param src: path to the existing archive, opened read-only; a binary
        file-like object positioned at the start of an archive is also accepted.
    :param dst: path the re-encrypted archive is written to.  It must not exist
        yet; on any failure no file is left at this path.
    :param old_password: password currently protecting the archive.
    :param new_password: password to protect the new archive with.
    """
    if not isinstance(old_password, str) or not isinstance(new_password, str):
        raise TypeError("passwords must be strings")
    if old_password == new_password:
        raise ValueError("new password must differ from the old password")

    dst_path = pathlib.Path(os.fspath(dst))
    if dst_path.exists():
        raise FileExistsError(f"destination already exists: {dst_path}")

    src_fp: BinaryIO
    opened_here = False
    if isinstance(src, (str, os.PathLike)):
        src_path = pathlib.Path(os.fspath(src))
        # Read-only open: the source is never written to.
        src_fp = open(src_path, "rb")
        opened_here = True
    elif hasattr(src, "read") and hasattr(src, "seek"):
        src_fp = src  # type: ignore[assignment]
    else:
        raise TypeError("src must be a path or a seekable binary file object")

    try:
        # Imported lazily: py7zr/__init__.py imports this module while the
        # package itself is still initializing.
        from py7zr.py7zr import SevenZipFile

        # Pass 0: parse and verify the old password / CRCs before touching dst.
        archive = SevenZipFile(src_fp, mode="r", password=old_password)
    except BaseException:
        if opened_here:
            src_fp.close()
        raise

    try:
        header = archive.header
        if header.main_streams is None or header.main_streams.unpackinfo is None:
            raise UnsupportedCompressionMethodError(None, "archive contains no encrypted data folders")
        folders = header.main_streams.unpackinfo.folders
        _validate_rotation_shape(folders)

        # Verification pass: full content CRC check with the old password.
        for folder_index, folder in enumerate(folders):
            _verify_folder(archive, folder, folder_index, old_password)
        # Decoders carry large per-folder dictionaries; reclaim them before the
        # second pass allocates its AES machinery.
        gc.collect()

        # Everything above must succeed before the destination is created.
        afterheader = archive.afterheader
        sig_header = archive.sig_header
        streams = header.main_streams
        packinfo = streams.packinfo

        # Re-point folder password state used by later readers.
        for folder in folders:
            folder.password = new_password
            # Drop cached decompressors built with the old password.
            folder.decompressor = None

        tmp_path = dst_path.with_name(dst_path.name + ".rotating-%d" % os.getpid())
        try:
            with open(tmp_path, "wb") as dst_fp:
                # Copy the 32-byte signature skeleton; offsets/sizes/CRC are
                # rewritten at the end once the real header position is known.
                src_fp.seek(0)
                skeleton = src_fp.read(afterheader)
                if len(skeleton) != afterheader or skeleton[: len(MAGIC_7Z)] != MAGIC_7Z:
                    raise Bad7zFile("invalid 7z signature header")
                dst_fp.write(skeleton)

                # Pass 2: streaming AES-only re-encryption of each packed stream.
                new_crcs: list[int] = []
                new_digest_defined: list[bool] = []
                for folder_index, folder in enumerate(folders):
                    absolute = afterheader + _folder_pack_position(header, folder_index)
                    packsize = packinfo.packsizes[folder_index]
                    new_packsize, new_digest = _reencrypt_folder(
                        src_fp,
                        dst_fp,
                        folder,
                        absolute,
                        packsize,
                        old_password,
                        new_password,
                    )
                    if new_packsize != packsize:
                        # CBC over the same aligned plaintext must keep the size.
                        raise Bad7zFile(
                            "re-encrypted folder %d changed packed size %d -> %d"
                            % (folder_index, packsize, new_packsize)
                        )
                    # Keep the PackInfo CRC vector exactly as long as the source
                    # one: only streams that had a stored CRC get a refreshed one.
                    if folder_index < len(packinfo.digestdefined) and packinfo.digestdefined[folder_index]:
                        new_crcs.append(new_digest)
                        new_digest_defined.append(True)
                # Refresh PackInfo CRCs to describe the new ciphertext.  Sizes
                # and positions are unchanged because re-encryption is length
                # preserving.
                if packinfo.digestdefined:
                    packinfo.crcs = new_crcs
                    packinfo.digestdefined = new_digest_defined
                    packinfo.enable_digests = len(new_crcs) > 0

                # Rewrite the header (with new folder AES properties and, when
                # the source had one, a freshly IV'd encrypted header folder).
                header_pos, header_len, header_crc = _reencrypt_header(
                    header, dst_fp, afterheader, new_password
                )
                sig_header.nextheaderofs = header_pos - afterheader
                sig_header.calccrc(header_len, header_crc)
                sig_header.write(dst_fp)
                dst_fp.flush()
                os.fsync(dst_fp.fileno())
            # Atomic publish: the destination path only appears on success.
            os.replace(tmp_path, dst_path)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            raise
    finally:
        archive.close()
        if opened_here:
            src_fp.close()
