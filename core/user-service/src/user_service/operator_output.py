"""Publish operator files inside a verified private directory."""
from contextlib import contextmanager
import os
from pathlib import Path


@contextmanager
def open_private_output_parent(path):
    path = Path(path).absolute()
    if not path.name or '..' in path.parts:
        raise ValueError('Output must name a file without parent traversal')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        # Keep each parent pinned while opening its child without following links.
        for component in path.parent.parts[1:]:
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        meta = os.fstat(directory)
        if meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
            raise ValueError('Private operator-owned output directory required')
        yield directory, path.name
    finally:
        os.close(directory)



@contextmanager
def open_new_private_output(path):
    with open_private_output_parent(path) as (directory, name):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(name, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
                yield stream
        except BaseException:
            os.unlink(name, dir_fd=directory)
            raise
