"""Durable, atomic publication of the editable action-policy file (EG-02).

publish() never leaves the active path missing or partly written:

  1. write  the new document to <name>.new          (fault point "write")
  2. flush  fsync it                                (fault point "flush")
  3. backup copy the CURRENT active bytes to <name>.previous, through its own
            temporary file, fsync, then read it back and compare (fault point "backup")
  4. rename os.replace(<name>.new, <name>): atomic; the active path holds the old
            or the new bytes at every instant           (fault point "rename")
  5. sync   fsync the directory so the rename survives a crash (fault point "sync")

A failure before step 4 leaves the active file untouched. A failure in step 5
(after the rename) restores the old bytes atomically before raising, so the
caller's "unchanged" answer stays true. Every failure raises PolicyStoreError and
the caller keeps the old policy in memory.
"""
import os
from pathlib import Path

FAULT_POINTS = ("write", "flush", "backup", "rename", "sync")


class PolicyStoreError(OSError):
    pass


class PolicyStoreUncertain(PolicyStoreError):
    """The rename happened, the directory sync failed and the old bytes could not be put back.

    The active file holds the complete NEW policy (valid); the caller must make
    memory match it rather than keep serving the old one."""


def _fault(point):
    """Test hook: tests replace this to inject a failure at one step."""


def _fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_durably(path, data, mode=0o600):
    temporary = path.with_name("." + path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    _fsync_dir(path.parent)


def publish(path, data):
    """Atomically replace ``path`` with ``data`` (bytes); keep the old bytes in <name>.previous."""
    target = Path(path)
    new = target.with_name("." + target.name + ".new")
    previous = target.with_name(target.name + ".previous")
    old = target.read_bytes() if target.exists() else None
    try:
        _fault("write")
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            _fault("flush")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(new, 0o600)
        if old is not None:
            _fault("backup")
            _write_durably(previous, old)
            if previous.read_bytes() != old:
                raise PolicyStoreError("policy backup did not verify")
        _fault("rename")
        os.replace(new, target)
    except OSError as error:
        try:
            new.unlink()
        except OSError:
            pass
        raise PolicyStoreError("policy not published: %s" % error) from None
    try:
        _fault("sync")
        _fsync_dir(target.parent)
    except OSError as error:
        if old is None:
            raise PolicyStoreUncertain("policy file written; directory sync failed: %s" % error) from None
        else:
            # Past the rename: put the old bytes back so "unchanged" is true.
            try:
                _write_durably(target, old)
            except OSError:
                raise PolicyStoreUncertain("policy file holds the new policy; directory sync failed: %s" % error) from None
        raise PolicyStoreError("policy not published (directory sync failed): %s" % error) from None
