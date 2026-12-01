"""Verify the complete locked private dependency graph without fetching Git."""
import email.parser
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
import zipfile

_REVISION = r'(?:v\d+\.\d+\.\d+|[0-9a-f]{40})'
_PACKAGE = (
    r'(controlplane-[a-z]+|operator-ban-store|auth-service|spanopticon-models|spanopticon-tests)'
)
_REQUIREMENT = re.compile(
    rf'{_PACKAGE} @ git\+https://github.com/hyperme-sh/([a-z-]+)\.git@({_REVISION})'
    r'(#subdirectory=core/user-service/contracts)?'
)
_REPO_ALIASES = {
    'operator-ban-store': 'user-service',
    'spanopticon-models': 'controlplane-models',
    'spanopticon-tests': 'controlplane-tests',
}


def parse_requirement(requirement):
    match = _REQUIREMENT.fullmatch(requirement)
    if not match:
        raise ValueError('Unsupported dependency pin')
    name, repo, revision, subdirectory = match.groups()
    expected_repo = _REPO_ALIASES.get(name, name)
    if repo != expected_repo or bool(subdirectory) != (name == 'operator-ban-store'):
        raise ValueError('Unexpected dependency owner or subdirectory')
    return name, expected_repo, revision, bool(subdirectory)


def parse_lock_git(source):
    match = re.fullmatch(
        rf'https://github.com/hyperme-sh/([a-z-]+)\.git(?:\?(?P<query>[^#]*))?#(?P<commit>[0-9a-f]{{40}})',
        source,
    )
    if not match:
        raise ValueError('Unsupported locked git source')
    query = match.group('query') or ''
    commit = match.group('commit')
    rev_match = re.search(r'(?:^|&)rev=([^&]+)', query)
    if not rev_match:
        raise ValueError('Locked git source missing rev')
    return rev_match.group(1), commit, query


def fixture_lock_source(repo, dependency_revision, artifact_revision, subdirectory):
    prefix = 'subdirectory=core%2Fuser-service%2Fcontracts&' if subdirectory else ''
    return f'https://github.com/hyperme-sh/{repo}.git?{prefix}rev={dependency_revision}#{artifact_revision}'


def requirement_matches_lock(requirement, locked_entry):
    _name, _repo, revision, _subdirectory = parse_requirement(requirement)
    lock_git = locked_entry['source']['git']
    lock_rev, lock_commit, _query = parse_lock_git(lock_git)
    if revision.startswith('v'):
        if revision != lock_rev:
            raise ValueError('Declared dependency differs from locked dependency')
    elif revision != lock_rev or revision != lock_commit:
        raise ValueError('Declared dependency differs from locked dependency')
    return parse_requirement(requirement)[0]


def verify(root):
    root = Path(root)
    directory = root / 'tests_artifacts/dependencies'
    records = json.loads((directory / 'manifest.json').read_text())['dependencies']
    project = tomllib.loads((root / 'pyproject.toml').read_text())
    lock = tomllib.loads((root / 'uv.lock').read_text())
    locked = {}
    for entry in lock['package']:
        if 'git' in entry['source']:
            if entry['name'] in locked:
                raise ValueError('Ambiguous locked dependency')
            locked[entry['name']] = entry
    if not locked or len(records) != len(locked) or {r['distribution'] for r in records} != set(locked):
        raise ValueError('Fixture inventory differs from locked dependencies')

    def references(requirements):
        children = set()
        for requirement in requirements:
            if 'git+' not in requirement:
                continue
            base, separator, marker = requirement.partition(' ; ')
            if separator:
                if not re.fullmatch(r"extra == (['\"])[a-z0-9-]+\1", marker):
                    raise ValueError('Unsupported conditional dependency')
                continue
            name = requirement_matches_lock(base, locked[parse_requirement(base)[0]])
            children.add(name)
        return children

    roots = references(
        project['project']['dependencies'] + project.get('dependency-groups', {}).get('dev', [])
    )
    graph, wheels = {}, []
    for record in records:
        name = record['distribution']
        dependency_revision = record['dependency_revision']
        artifact_revision = record['artifact_revision']
        if not re.fullmatch(_REVISION, dependency_revision) or not re.fullmatch('[0-9a-f]{40}', artifact_revision):
            raise ValueError('Fixture does not match dependency revision')
        repo = _REPO_ALIASES.get(name, name)
        source = fixture_lock_source(
            repo, dependency_revision, artifact_revision, name == 'operator-ban-store'
        )
        if locked[name]['source'] != {'git': source} or locked[name]['version'] != record['version']:
            raise ValueError('Fixture does not match locked dependency')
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
            declared_git = sorted(r for r in info.get_all('Requires-Dist', []) if 'git+' in r)
            if declared_git != record.get('declared_git_requirements', []):
                raise ValueError('Audited transitive dependency declarations differ from fixture')
            graph[name] = references(info.get_all('Requires-Dist', []))
        wheels.append(wheel.resolve())
    reached, pending = set(), list(roots)
    while pending:
        name = pending.pop()
        if name not in reached:
            reached.add(name)
            pending.extend(graph[name])
    if reached != set(locked):
        raise ValueError('Unreachable private dependency fixture')
    return wheels


if __name__ == '__main__':
    print('\n'.join(str(p) for p in verify(sys.argv[1])))