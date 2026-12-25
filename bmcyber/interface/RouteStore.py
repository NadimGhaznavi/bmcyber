"""One operator-owned exchange directory, serialized across CLI processes."""
from contextlib import contextmanager
import fcntl
import json
import os
from tempfile import NamedTemporaryFile

from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DManaged import Managed as M
from bmcyber.interface.Applications import fields, unique_keys


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError
    return json.loads(path.read_bytes(), object_pairs_hook=unique_keys)


def publish(directory, name, data):
    with NamedTemporaryFile(dir=directory, mode='w', delete=False) as out:
        try:
            json.dump(data, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, directory / name)
        finally:
            if os.path.exists(out.name):
                os.unlink(out.name)


@contextmanager
def locked(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        registry = read(directory / M.REGISTRY)
        fields(registry, {A.VERSION, M.ROUTES})
        if (type(registry[A.VERSION]) is not int or registry[A.VERSION] != M.VERSION
                or not isinstance(registry[M.ROUTES], dict)):
            raise ValueError
        yield registry[M.ROUTES]
        os.fsync(fd)
    finally:
        os.close(fd)
