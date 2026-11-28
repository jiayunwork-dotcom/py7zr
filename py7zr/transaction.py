#!/usr/bin/python -u
#
# p7zr library
#
# Copyright (c) 2019-2024 Hiroshi Miura <miurahr@linux.com>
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
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
#
"""Transactional extraction into a directory.

This module implements the all-or-nothing extraction mode used when
``transaction=True`` is passed to :meth:`SevenZipFile.extract` or
:meth:`SevenZipFile.extractall`.  The first version targets plain
directories on Linux/POSIX systems.

The selected members are decoded into a private staging directory inside
the target directory.  Only when every selected member has been decoded
and verified (CRC, password and truncation checks performed by the
worker) does the transaction publish the result: pre-existing regular
files are replaced by rename after their original inode has been saved
as a hard-link backup, so a rollback restores bytes, mode and
modification time in a single rename.  Entries created by the batch are
removed on rollback.  No transaction temporary files are left behind
once the call returns, whether it succeeds or fails.

Concurrent transactions against the same target directory are serialized
with an advisory lock held on the target directory itself, so two
processes extracting in this mode observe a result equivalent to a
sequential execution, and a failing batch never undoes another batch's
committed writes.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from py7zr.exceptions import TransactionError, TransactionValidationError
from py7zr.helpers import ArchiveTimestamp

# Prefix of the private staging directory created inside the target directory.
STAGING_PREFIX = ".py7zr-tx-"


def validate_member_name(name: str) -> tuple[str, ...]:
    """Validate an archive member name for transactional extraction.

    Unlike the legacy sanitizer, nothing is silently rewritten: a name
    that is absolute, contains a backslash, or has a ``.`` or ``..``
    path segment rejects the whole batch.  Returns the path segments.
    """
    if not name:
        raise TransactionValidationError("Empty member name is not allowed in transaction mode.")
    if "\x00" in name:
        raise TransactionValidationError(f"Member name contains a null byte: {name!r}")
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        raise TransactionValidationError(f"Absolute member path is not allowed in transaction mode: {name!r}")
    if "\\" in name:
        raise TransactionValidationError(f"Member name contains a backslash: {name!r}")
    segments = name.split("/")
    if segments and segments[-1] == "":
        # A single trailing slash merely marks a directory entry.
        segments = segments[:-1]
    if not segments:
        raise TransactionValidationError(f"Member name has no target: {name!r}")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise TransactionValidationError(f"Member name contains a bad path segment: {name!r}")
    return tuple(segments)


def classify_member(member: Any) -> bool:
    """Classify an archive member for transactional extraction.

    Returns True when the member is a directory and False when it is a
    regular file.  Links and special files reject the whole batch by
    raising TransactionValidationError.  The classification mirrors the
    extraction worker: archives written by older py7zr versions carry
    unix permission bits without file-type bits and are still treated
    as regular files.
    """
    name = getattr(member, "filename", "?")
    if member.is_symlink or member.is_junction or member.is_socket:
        raise TransactionValidationError(f"Links and special files are not allowed in transaction mode: {name!r}")
    fmt = member.st_fmt
    if fmt is not None and fmt not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise TransactionValidationError(f"Special member type is not allowed in transaction mode: {name!r}")
    return bool(member.is_directory or fmt == stat.S_IFDIR)


@dataclass
class _MemberSpec:
    """A selected member passed to the transaction."""

    segments: tuple[str, ...]
    is_directory: bool
    properties: Mapping[str, Any]
    member_id: int


@dataclass
class _FilePlan:
    """A selected regular file member."""

    member_id: int
    staging: pathlib.Path  # where the worker writes the decoded content
    target: pathlib.Path  # final path inside the target directory
    properties: Mapping[str, Any]
    overwrite: bool  # True when a pre-existing regular file is replaced


@dataclass
class _DirPlan:
    """A selected directory member."""

    target: pathlib.Path
    properties: Mapping[str, Any]
    existed: bool  # True when the directory already exists on disk


@dataclass
class _Plan:
    files: list[_FilePlan] = field(default_factory=list)
    dirs: list[_DirPlan] = field(default_factory=list)
    # Directories the batch has to create, including implicit parents,
    # sorted shallowest first.
    create_dirs: list[pathlib.Path] = field(default_factory=list)


class ExtractionTransaction:
    """Drive a single all-or-nothing extraction batch.

    The lifecycle is: :meth:`prepare` (lock, validate, staging layout),
    worker decode into :attr:`tree`, :meth:`commit` (backup + publish),
    and on any failure :meth:`rollback`.  :meth:`cleanup` removes the
    staging directory and releases the lock and must always be called.
    """

    def __init__(self, target: pathlib.Path) -> None:
        if not target.is_absolute():
            target = pathlib.Path(os.getcwd()).joinpath(target)
        self.target = target
        self.staging: pathlib.Path | None = None
        self.tree: pathlib.Path | None = None
        self._backup: pathlib.Path | None = None
        self._lock_fd: int | None = None
        self._plan = _Plan()
        # Journals used by rollback.
        self._overwritten: list[tuple[pathlib.Path, pathlib.Path]] = []  # (target, backup)
        self._new_files: list[pathlib.Path] = []
        self._new_dirs: list[pathlib.Path] = []
        self._dir_attrs: list[tuple[pathlib.Path, int, int, int]] = []  # (path, mode, atime_ns, mtime_ns)
        self._target_times: tuple[int, int] | None = None  # (atime_ns, mtime_ns) of the target directory
        self._rolled_back = False

    # ------------------------------------------------------------------
    # preparation phase
    # ------------------------------------------------------------------
    def prepare(self, members: list[_MemberSpec]) -> _Plan:
        """Lock the target directory, validate members against the live
        filesystem and create the staging layout.  Raises
        TransactionValidationError when the batch must be rejected.
        """
        self._lock()
        try:
            self._validate_disk_state(members)
            self._record_dir_metadata(members)
            self._build_plan(members)
        except BaseException:
            self._unlock()
            raise
        return self._plan

    def _lock(self) -> None:
        if os.name != "posix":
            raise TransactionError("Transactional extraction is only supported on POSIX platforms.")
        try:
            import fcntl
        except ImportError:  # pragma: no cover
            raise TransactionError("Transactional extraction requires the fcntl module.")
        try:
            fd = os.open(self.target, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError as e:
            raise TransactionError(f"Cannot lock target directory {self.target}: {e}")
        try:
            # Serialize concurrent transactions against the same directory:
            # the lock is held from validation until commit or rollback is
            # finished, which makes concurrent batches equivalent to a
            # sequential execution.
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        self._lock_fd = fd

    def _unlock(self) -> None:
        if self._lock_fd is not None:
            try:
                import fcntl

                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(self._lock_fd)
            self._lock_fd = None

    def _validate_disk_state(self, members: list[_MemberSpec]) -> None:
        """Reject the batch when members or the live target tree conflict."""
        seen_files: set[tuple[str, ...]] = set()
        seen_dirs: set[tuple[str, ...]] = set()
        for member in members:
            if member.segments in seen_files or member.segments in seen_dirs:
                raise TransactionValidationError(f"Multiple members share the same target: {'/'.join(member.segments)!r}")
            if member.is_directory:
                seen_dirs.add(member.segments)
            else:
                seen_files.add(member.segments)
        # Occupancy conflicts inside the batch: no regular file member may
        # be an ancestor of another member.
        for member in members:
            for i in range(1, len(member.segments)):
                if member.segments[:i] in seen_files:
                    raise TransactionValidationError(
                        f"Member {'/'.join(member.segments)!r} conflicts with"
                        f" file member {'/'.join(member.segments[:i])!r}"
                    )
        # Conflicts with the current state of the target directory.  Any
        # symbolic link on the target path rejects the batch, and only
        # same-type entries may be reused (regular files are overwritten,
        # directories are entered).
        for member in members:
            current = self.target
            for segment in member.segments[:-1]:
                current = current.joinpath(segment)
                try:
                    st = os.lstat(current)
                except FileNotFoundError:
                    break  # remaining components will be created
                if stat.S_ISLNK(st.st_mode):
                    raise TransactionValidationError(f"Target path contains a symbolic link: {current}")
                if not stat.S_ISDIR(st.st_mode):
                    raise TransactionValidationError(f"Target path component is not a directory: {current}")
            final = self.target.joinpath(*member.segments)
            try:
                st = os.lstat(final)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise TransactionValidationError(f"Target path is a symbolic link: {final}")
            if member.is_directory:
                if not stat.S_ISDIR(st.st_mode):
                    raise TransactionValidationError(f"Directory member {final} conflicts with a non-directory")
            elif not stat.S_ISREG(st.st_mode):
                raise TransactionValidationError(f"Only regular files can be overwritten, not: {final}")

    def _record_dir_metadata(self, members: list[_MemberSpec]) -> None:
        """Record mode and timestamps of every directory the batch may
        touch: the target directory itself, every pre-existing ancestor
        of a member target, and every pre-existing member directory.
        A rollback restores them, so the directory returns to its
        pre-call state even for side effects such as mtime updates of
        parent directories.  Must run before the staging directory is
        created inside the target.
        """
        recorded: set[pathlib.Path] = set()

        def record(path: pathlib.Path) -> None:
            if path in recorded:
                return
            try:
                st = os.lstat(path)
            except OSError:
                return
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                recorded.add(path)
                self._dir_attrs.append((path, stat.S_IMODE(st.st_mode), st.st_atime_ns, st.st_mtime_ns))

        record(self.target)
        if self.target in recorded:
            st = os.lstat(self.target)
            self._target_times = (st.st_atime_ns, st.st_mtime_ns)
        for member in members:
            final = self.target.joinpath(*member.segments)
            parent = final.parent
            while parent != self.target and parent.is_relative_to(self.target):
                if not os.path.lexists(parent):
                    break
                record(parent)
                parent = parent.parent
            if member.is_directory:
                record(final)

    def _build_plan(self, members: list[_MemberSpec]) -> None:
        staging = pathlib.Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=self.target))
        self.staging = staging
        self.tree = staging.joinpath("tree")
        self._backup = staging.joinpath("backup")
        os.mkdir(self.tree)
        os.mkdir(self._backup)
        create: set[pathlib.Path] = set()
        for member in members:
            final = self.target.joinpath(*member.segments)
            if member.is_directory:
                existed = os.path.lexists(final)
                self._plan.dirs.append(_DirPlan(final, member.properties, existed))
                if not existed:
                    create.add(final)
            else:
                self._plan.files.append(
                    _FilePlan(
                        member.member_id,
                        self.tree.joinpath(*member.segments),
                        final,
                        member.properties,
                        os.path.lexists(final),
                    )
                )
            # Implicit parent directories that the batch has to create.
            parent = final.parent
            while parent != self.target and parent.is_relative_to(self.target):
                if os.path.lexists(parent):
                    break
                create.add(parent)
                parent = parent.parent
        self._plan.create_dirs = sorted(create, key=lambda p: len(p.parts))

    # ------------------------------------------------------------------
    # commit phase
    # ------------------------------------------------------------------
    def commit(self) -> None:
        """Publish the staged tree into the target directory.

        Existing regular files are saved as hard-link backups first, then
        replaced by rename.  Any exception raised here leaves the journals
        ready for :meth:`rollback`.
        """
        assert self._backup is not None
        # Backup phase: save the inode of every regular file being replaced.
        for entry in self._plan.files:
            if not entry.overwrite:
                continue
            backup = self._backup.joinpath(entry.target.relative_to(self.target))
            backup.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(entry.target, backup)
            except OSError:
                # Filesystem without hard-link support: fall back to a copy
                # that still preserves bytes, mode and timestamps.
                shutil.copy2(entry.target, backup)
            self._overwritten.append((entry.target, backup))
        # Publish phase: create directories, then move files into place.
        for path in self._plan.create_dirs:
            if not os.path.lexists(path):
                os.mkdir(path)
                self._new_dirs.append(path)
        for entry in self._plan.files:
            os.rename(entry.staging, entry.target)
            if not entry.overwrite:
                self._new_files.append(entry.target)
        # Apply archived attributes: files first, then directories from the
        # deepest one up so that mtimes of parents are set last.
        for entry in self._plan.files:
            set_member_properties(entry.target, entry.properties)
        for dir_entry in sorted(self._plan.dirs, key=lambda e: len(e.target.parts), reverse=True):
            set_member_properties(dir_entry.target, dir_entry.properties)

    # ------------------------------------------------------------------
    # rollback / cleanup
    # ------------------------------------------------------------------
    def rollback(self) -> None:
        """Best-effort restore of the target directory to its pre-call state.

        Overwritten files get their saved inode back (bytes, mode and mtime
        in one rename), entries created by the batch are removed, and
        pre-existing directories get their recorded attributes back.
        """
        # Restore directory modes first, shallowest first, so that a
        # directory the commit phase made unwritable becomes traversable
        # again before entries underneath it are restored or removed.
        for path, mode, _, _ in sorted(self._dir_attrs, key=lambda a: len(a[0].parts)):
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        # Directories created by the batch may have been given a
        # non-writable archive mode: make them traversable and writable
        # again, shallowest first, so their contents can be removed.
        for path in sorted(self._new_dirs, key=lambda p: len(p.parts)):
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass
        for target, backup in self._overwritten:
            try:
                os.rename(backup, target)
            except OSError:
                pass
        self._overwritten.clear()
        for path in self._new_files:
            try:
                path.unlink()
            except OSError:
                pass
        self._new_files.clear()
        for path in sorted(self._new_dirs, key=lambda p: len(p.parts), reverse=True):
            try:
                path.rmdir()
            except OSError:
                pass
        self._new_dirs.clear()
        # Directory timestamps are restored last: the operations above
        # may have touched them again.
        for path, _, atime_ns, mtime_ns in self._dir_attrs:
            try:
                os.utime(path, ns=(atime_ns, mtime_ns))
            except OSError:
                pass
        self._dir_attrs.clear()
        self._rolled_back = True

    def cleanup(self) -> None:
        """Remove the staging directory and release the directory lock.

        The staging directory is removed while the lock is still held, so
        that the whole restore of a rolled-back batch is atomic with
        respect to other transactions on the same directory.
        """
        if self.staging is not None:
            shutil.rmtree(self.staging, ignore_errors=True)
            self.staging = None
        if self._rolled_back and self._target_times is not None:
            # Removing the staging directory updated the target directory
            # timestamps once more; restore the pre-call ones last.
            try:
                os.utime(self.target, ns=self._target_times)
            except OSError:
                pass
            self._target_times = None
        self._unlock()


def set_member_properties(outfilename: pathlib.Path, properties: Mapping[str, Any]) -> None:
    """Set modification time and permissions of an extracted member.

    This implements the same rules as the classic post-extraction pass.
    """
    lastwritetime = properties.get("lastwritetime")
    if lastwritetime is not None:
        lastmodified = ArchiveTimestamp(lastwritetime).totimestamp()
        os.utime(str(outfilename), times=(lastmodified, lastmodified))
    if os.name == "posix":
        st_mode = properties["posix_mode"]
        if st_mode is not None:
            outfilename.chmod(st_mode)
            return
    # fallback: only set readonly if specified
    if properties["readonly"] and not properties["is_directory"]:
        ro_mask = 0o777 ^ (stat.S_IWRITE | stat.S_IWGRP | stat.S_IWOTH)
        outfilename.chmod(outfilename.stat().st_mode & ro_mask)
