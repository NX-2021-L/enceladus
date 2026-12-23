"""snapshot.py -- unpack a per-commit tarball into temporary storage, and keep it while warm.

ENC-TSK-T64-0D (BRD DOC-DAA271DB76AF section 5.3, Security). A snapshot is refused whole,
before anything of it is readable, when any member is:

* an absolute path, or one with a parent reference (``..``),
* a device, a fifo or any other special type,
* a duplicate, or a path that collides with a file or directory already written (or with a
  skipped link),
* over a bound: one file, the unpacked total, or the member count.

A link (symbolic or hard) is rejected as an ENTRY, not as the archive (plan lead's reading of
the BRD, because a readable repo can hold a few): it is never written to disk and never
followed, it is counted and its path recorded, ``code.tree`` lists it as type "link" with no
target, and ``code.get`` on it is refused. The answer says how many were skipped.

Nothing is extracted with ``TarFile.extract``: each regular file is created with
``O_EXCL`` and mode 0644 under a root this module made, so no member can set a mode,
an owner or a link, and none can write outside the root.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import threading
from typing import Any, Callable, Dict, List, Optional

MAX_ARCHIVE_BYTES = 150 * 1024 * 1024  # the compressed tarball (matches the fill's own bound)
MAX_UNPACKED_BYTES = 300 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_MEMBERS = 60_000
MAX_LINKS_RECORDED = 5000  # paths kept for listing; the count is always exact
KEEP_WARM = 2
_CHUNK = 1024 * 256


class SnapshotRejected(Exception):
    """The archive is unsafe or over a bound. ``reason`` is a stable word; ``member`` is trimmed."""

    def __init__(self, reason: str, message: str, member: str = ""):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.member = member[:200]


def _split(name: str) -> List[str]:
    return [p for p in name.split("/") if p not in ("", ".")]


def unpack(archive_path: str, dest_root: str, *, max_unpacked: int = MAX_UNPACKED_BYTES,
           max_file: int = MAX_FILE_BYTES, max_members: int = MAX_MEMBERS) -> Dict[str, Any]:
    """Unpack ``archive_path`` under ``dest_root`` (created here, must not exist). Returns counts.

    On any refusal the partly written tree is removed and ``SnapshotRejected`` is raised.
    """
    if os.path.lexists(dest_root):
        raise SnapshotRejected("dest_exists", "the unpack root already exists")
    os.makedirs(dest_root, mode=0o755)
    real_root = os.path.realpath(dest_root)
    files = dirs = total = members = link_count = 0
    links: List[str] = []
    link_set = set()
    try:
        with tarfile.open(archive_path, mode="r|gz") as tar:
            for member in tar:
                members += 1
                if members > max_members:
                    raise SnapshotRejected("too_many_members", f"the archive holds more than {max_members} members")
                name = member.name
                if name.startswith("/") or (len(name) > 1 and name[1] == ":" and name[0].isalpha()):
                    raise SnapshotRejected("absolute_path", "the archive holds an absolute path", name)
                parts = _split(name)
                if any(p == ".." for p in parts):
                    raise SnapshotRejected("parent_reference", "the archive holds a parent reference", name)
                if member.issym() or member.islnk():
                    rel_link = parts[1:]
                    if rel_link:
                        link_count += 1
                        link_set.add("/".join(rel_link))
                        if len(links) < MAX_LINKS_RECORDED:
                            links.append("/".join(rel_link))
                    continue  # never written, never followed
                if not (member.isreg() or member.isdir()):
                    raise SnapshotRejected("special_file", "the archive holds a device, fifo or other special file", name)
                rel = parts[1:]  # a GitHub tarball has one top directory (<owner>-<repo>-<sha>); drop it
                if not rel:
                    if member.isreg():
                        raise SnapshotRejected("layout", "the archive has a file outside its top directory", name)
                    continue
                if any("/".join(rel[:i]) in link_set for i in range(1, len(rel) + 1)):
                    raise SnapshotRejected("collision", "a member sits at or under a link that was skipped", name)
                target = os.path.join(real_root, *rel)
                if os.path.commonpath([os.path.realpath(os.path.dirname(target)), real_root]) != real_root:
                    raise SnapshotRejected("outside_root", "a member would be written outside the unpack root", name)
                if member.isdir():
                    try:
                        os.makedirs(target, mode=0o755, exist_ok=True)
                    except (FileExistsError, NotADirectoryError):
                        raise SnapshotRejected("collision", "a directory collides with a file", name)
                    dirs += 1
                    continue
                if member.size > max_file:
                    raise SnapshotRejected("file_too_large", f"a file is over {max_file} bytes", name)
                total += member.size
                if total > max_unpacked:
                    raise SnapshotRejected("archive_too_large", f"the archive unpacks past {max_unpacked} bytes", name)
                try:
                    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                except (FileExistsError, NotADirectoryError, IsADirectoryError):
                    raise SnapshotRejected("collision", "a member repeats or collides with another", name)
                with os.fdopen(fd, "wb") as out:
                    src = tar.extractfile(member)
                    written = 0
                    while src is not None:
                        chunk = src.read(_CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > member.size:
                            raise SnapshotRejected("size_mismatch", "a member is longer than its header says", name)
                        out.write(chunk)
                files += 1
    except SnapshotRejected:
        shutil.rmtree(dest_root, ignore_errors=True)
        raise
    except (tarfile.TarError, EOFError, OSError, UnicodeError) as exc:
        shutil.rmtree(dest_root, ignore_errors=True)
        raise SnapshotRejected("unreadable", f"the archive could not be read ({type(exc).__name__})")
    return {"files": files, "dirs": dirs, "bytes": total, "members": members, "links": links, "links_skipped": link_count}


class WarmCache:
    """Unpacked snapshots under ``base``, keyed by the S3 key (which carries the commit, so a hit is exact)."""

    def __init__(self, base: str, keep: int = KEEP_WARM):
        self.base = base
        self.keep = max(1, keep)
        self._lock = threading.Lock()

    def _entry(self, key: str) -> str:
        return os.path.join(self.base, hashlib.sha256(key.encode("utf-8")).hexdigest()[:24])

    def _evict(self, spare: int) -> None:
        entries = []
        for name in os.listdir(self.base) if os.path.isdir(self.base) else []:
            path = os.path.join(self.base, name)
            if os.path.isdir(path):
                try:
                    entries.append((os.path.getmtime(path), path))
                except OSError:
                    pass
        entries.sort()
        while len(entries) > spare:
            _, path = entries.pop(0)
            shutil.rmtree(path, ignore_errors=True)

    def ensure(self, key: str, fetch: Callable[[str], int]) -> str:
        """Return the directory holding the unpacked tree for ``key``; fetch and unpack when cold.

        ``fetch(path)`` writes the compressed tarball to ``path`` and returns its size; it raises on a bound.
        """
        with self._lock:
            os.makedirs(self.base, mode=0o755, exist_ok=True)
            entry = self._entry(key)
            tree = os.path.join(entry, "tree")
            done = os.path.join(entry, ".complete")
            if os.path.exists(done):
                os.utime(entry, None)
                return tree
            shutil.rmtree(entry, ignore_errors=True)  # a half-written entry from a killed invoke
            self._evict(self.keep - 1)
            os.makedirs(entry, mode=0o755)
            tar_path = os.path.join(entry, "snapshot.tar.gz")
            try:
                fetch(tar_path)
                stats = unpack(tar_path, tree)
                with open(os.path.join(entry, "links.json"), "w", encoding="utf-8") as fh:
                    json.dump({"links_skipped": stats["links_skipped"], "paths": stats["links"]}, fh)
                with open(done, "w", encoding="utf-8") as fh:
                    fh.write(key)
            except BaseException:
                shutil.rmtree(entry, ignore_errors=True)
                raise
            finally:
                try:
                    os.unlink(tar_path)
                except OSError:
                    pass
            return tree


def load_links(tree_root: str) -> Dict[str, Any]:
    """The links skipped when ``tree_root`` was unpacked: {"links_skipped": n, "paths": [...]}."""
    try:
        with open(os.path.join(os.path.dirname(tree_root), "links.json"), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {"links_skipped": int(data.get("links_skipped", 0)), "paths": [str(p) for p in data.get("paths", [])]}
    except (OSError, ValueError):
        return {"links_skipped": 0, "paths": []}
