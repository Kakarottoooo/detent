"""Bounded JSON files and OS-held leases for local state."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from . import wire


@contextmanager
def lease(path):
    with Path(path).open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError(f"local state already in use: {path}") from exc
        yield


def read_json(path):
    with Path(path).open("rb") as source:
        return wire.loads(source.read(wire.MAX_BYTES + 1))


def write_json(path, value):
    path = Path(path)
    payload = wire.dumps(value)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as target:
            temporary = Path(target.name)
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
