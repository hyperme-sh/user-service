"""Bind both owner distributions in a deterministic, inspectable release archive."""
import argparse
from contextlib import contextmanager
import email.parser
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import zipfile

PACKAGES = {'user-service': 'user_service', 'operator-ban-store': 'operator_ban_store'}
MAX_DELIVERY_BYTES = 512 * 1024 * 1024


def wheel_snapshot(raw, distribution):
    package = PACKAGES[distribution]
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or any('..' in PurePosixPath(n).parts or n.startswith('/') for n in names):
            raise ValueError('Unsafe or duplicate wheel member')
        metadata = [n for n in names if re.fullmatch(re.escape(package) + r'-[^/]+\.dist-info/METADATA', n)]
        if len(metadata) != 1:
            raise ValueError('Expected owner distribution metadata')
        info = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
        versions = info.get_all('Version', [])
        if info.get_all('Name') != [distribution] or len(versions) != 1:
            raise ValueError('Ambiguous owner identity')
        version = versions[0]
        prefix = f'{package}-{version}.dist-info/'
        if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version) or metadata[0] != prefix+'METADATA':
            raise ValueError('Invalid owner version')
        runtime = [n for n in names if not n.startswith(prefix)]
        if package+'/__init__.py' not in runtime or any(not n.startswith(package+'/') for n in runtime):
            raise ValueError('Incomplete or unexpected owner runtime')
        return version, {n: hashlib.sha256(archive.read(n)).hexdigest() for n in sorted(runtime)}


def inspect(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) != len(PACKAGES):
            raise ValueError('Owner archive requires exactly two wheels')
        contracts, versions = {}, set()
        for distribution, package in PACKAGES.items():
            matches = [n for n in names if re.fullmatch(re.escape(package)+r'-[^/]+-py3-none-any\.whl', n)]
            if len(matches) != 1:
                raise ValueError('Missing or ambiguous owner wheel')
            version, contract = wheel_snapshot(archive.read(matches[0]), distribution)
            if matches[0] != f'{package}-{version}-py3-none-any.whl':
                raise ValueError('Wheel filename differs from metadata')
            versions.add(version)
            contracts[distribution] = contract
        if len(versions) != 1:
            raise ValueError('Mixed owner package versions')
    contract = (json.dumps({'schema_version': 1, 'coverage': 'complete packaged runtime of both owner distributions; installer metadata compatibility is separate', 'packaged_file_sha256': contracts}, sort_keys=True, indent=2)+'\n').encode()
    return contract, {'schema_version': 1, 'version': versions.pop(), 'artifact_sha256': hashlib.sha256(raw).hexdigest(), 'contract_sha256': hashlib.sha256(contract).hexdigest()}


def read_regular(path, *, directory=None, limit=MAX_DELIVERY_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise ValueError('Expected a regular owner artifact within the size limit')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(metadata.st_size + 1)
        if len(data) != metadata.st_size:
            raise ValueError('Owner artifact changed size while being read')
        return data
    finally:
        os.close(fd)


@contextmanager
def open_owner_directory(directory):
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(parent)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise ValueError('Expected an owner-controlled artifact directory')
        yield parent
    finally:
        os.close(parent)


def build(directory):
    directory = Path(directory)
    with open_owner_directory(directory) as parent:
        wheels = sorted(name for name in os.listdir(parent) if name.endswith('.whl'))
        if len(wheels) != len(PACKAGES):
            raise ValueError('Owner archive requires exactly two wheels')
        output = io.BytesIO()
        remaining = MAX_DELIVERY_BYTES
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_STORED) as archive:
            for wheel in wheels:
                member = zipfile.ZipInfo(wheel, date_time=(1980, 1, 1, 0, 0, 0))
                member.create_system = 3
                member.external_attr = 0o100644 << 16
                data = read_regular(wheel, directory=parent, limit=remaining)
                archive.writestr(member, data)
                remaining -= len(data)
        raw = output.getvalue()
        if len(raw) > MAX_DELIVERY_BYTES:
            raise ValueError('Owner archive exceeds the size limit')
        _, evidence = inspect(raw)
        name = f"user_service-{evidence['version']}.owner.zip"
        temporary = '.owner-' + secrets.token_hex(16)
        stage = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
        try:
            with os.fdopen(stage, 'wb') as stream:
                stream.write(raw)
            os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent)
            except FileNotFoundError:
                pass
        return directory / name


def export_bundle(raw, directory):
    contract, evidence = inspect(raw)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    (directory/'contract.json').write_bytes(contract)
    (directory/'evidence.json').write_text(json.dumps(evidence, sort_keys=True, indent=2)+'\n')
    return evidence


def export(path, directory):
    return export_bundle(read_regular(path), directory)


def require_source_revision(source_sha):
    if not re.fullmatch('[a-f0-9]{40}', source_sha):
        raise ValueError('Exact source revision required')


def qualify_bundle(raw, directory, source_sha):
    """Record this build without rewriting any historical release selection."""
    directory = Path(directory)
    evidence = export_bundle(raw, directory)
    digest = evidence['artifact_sha256']
    candidate = dict(schema_version=1, line=evidence['version'].rsplit('.', 1)[0],
        purpose='artifact-qualification', stable_release=False, source_sha=source_sha,
        components={'user-service': dict(version=evidence['version'], contract='contract.json',
            contract_sha256=evidence['contract_sha256'],
            artifact=dict(kind='package', uri='urn:sha256:' + digest, sha256=digest))})
    with (directory / 'release.json').open('x') as stream:
        stream.write(json.dumps(candidate, sort_keys=True, indent=2) + '\n')


def qualify(path, directory, source_sha):
    require_source_revision(source_sha)
    qualify_bundle(read_regular(path), directory, source_sha)


def verify_delivery(directory):
    """Match the pinned publisher's flat regular-file input boundary."""
    entries = list(Path(directory).iterdir())
    if not entries or any(not p.is_file() or p.is_symlink()
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]*', p.name)
            or p.name == 'release-manifest.json' for p in entries):
        raise ValueError('Tested delivery requires flat regular files with valid unique names')
    if sum(p.stat().st_size for p in entries) > MAX_DELIVERY_BYTES:
        raise ValueError('Tested delivery exceeds the pinned publisher size limit')


def read_job_archive(directory, requested):
    archive = Path(requested).absolute()
    if archive.parent != directory:
        raise ValueError('Expected an owner archive in the configured artifact directory')
    with open_owner_directory(directory) as parent:
        # Open a name from the pinned directory rather than an argument path.
        for name in os.listdir(parent):
            if name == archive.name and name.endswith('.owner.zip'):
                return read_regular(name, directory=parent)
    raise FileNotFoundError('Expected an owner archive in the configured artifact directory')


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=('Set SERVICE_ARTIFACT_DIR and OWNER_QUALIFICATION_DIR for authorized input and output '
                'directories. Defaults are the working directory and its qualification subdirectory.'),
    )
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('build'); create.add_argument('directory')
    read = sub.add_parser('export'); read.add_argument('archive'); read.add_argument('directory')
    qualification = sub.add_parser('qualify'); qualification.add_argument('archive'); qualification.add_argument('directory'); qualification.add_argument('source_sha')
    delivery = sub.add_parser('verify-delivery'); delivery.add_argument('directory')
    args = parser.parse_args(argv)
    artifact_directory = Path(os.environ.get('SERVICE_ARTIFACT_DIR') or Path.cwd()).absolute()
    if args.command in ('build', 'verify-delivery'):
        if Path(args.directory).absolute() != artifact_directory:
            parser.error('Directory must match the configured artifact directory')
        if args.command == 'build':
            print(build(artifact_directory))
        else:
            verify_delivery(artifact_directory)
        return

    output_directory = Path(os.environ.get('OWNER_QUALIFICATION_DIR') or Path.cwd() / 'qualification').absolute()
    if Path(args.directory).absolute() != output_directory:
        parser.error('Directory must match the configured qualification directory')
    if args.command == 'qualify':
        require_source_revision(args.source_sha)
    raw = read_job_archive(artifact_directory, args.archive)
    if args.command == 'export':
        export_bundle(raw, output_directory)
    else:
        qualify_bundle(raw, output_directory, args.source_sha)


if __name__ == '__main__':
    main()
