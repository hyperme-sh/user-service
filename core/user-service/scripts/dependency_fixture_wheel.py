"""Shared wheel-on-disk checks for dependency fixture verification scripts."""
import email.parser
import hashlib
from pathlib import Path
import zipfile


def verify_fixture_wheel(directory, record):
    """Validate a manifest wheel record against files under directory."""
    directory = Path(directory)
    name = record['distribution']
    filename = record['wheel']
    if Path(filename).name != filename or not filename.endswith('.whl'):
        raise ValueError('Fixture must stay in its directory')
    wheel = directory / filename
    if not wheel.resolve().is_relative_to(directory.resolve()):
        raise ValueError('Fixture escapes directory')
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != record['sha256']:
        raise ValueError('Fixture digest mismatch')
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata = [n for n in names if n.endswith('.dist-info/METADATA')]
        if len(names) != len(set(names)) or len(metadata) != 1:
            raise ValueError('Ambiguous wheel metadata')
        info = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
        if info.get_all('Name') != [name] or info.get_all('Version') != [record['version']]:
            raise ValueError('Fixture metadata differs from dependency')
    return wheel.resolve(), info