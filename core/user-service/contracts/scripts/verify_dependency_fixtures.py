"""Verify published dependency wheels against project pins and the frozen lock."""
import json
from pathlib import Path
import re
import sys
import tomllib

_shared_scripts = Path(__file__).resolve().parents[2] / 'scripts'
if str(_shared_scripts) not in sys.path:
    sys.path.insert(0, str(_shared_scripts))
from dependency_fixture_wheel import verify_fixture_wheel

_REVISION = r'(?:v\d+\.\d+\.\d+|[0-9a-f]{40})'


def verify(root):
    root = Path(root)
    directory = root / 'tests_artifacts/dependencies'
    records = json.loads((directory / 'manifest.json').read_text())['dependencies']
    project = tomllib.loads((root / 'pyproject.toml').read_text())
    lock = tomllib.loads((root / 'uv.lock').read_text())
    declared = {}
    for requirement in project['project']['dependencies'] + project.get('dependency-groups', {}).get('dev', []):
        if 'git+' in requirement:
            match = re.fullmatch(
                rf'(controlplane-[a-z]+) @ git\+https://github.com/hyperme-sh/\1\.git@({_REVISION})',
                requirement,
            )
            if not match or match[1] in declared:
                raise ValueError('Unsupported or duplicate dependency pin')
            declared[match[1]] = match[2]
    if not declared or len(records) != len(declared) or {r['distribution'] for r in records} != set(declared):
        raise ValueError('Fixture inventory differs from declared dependencies')
    wheels = []
    for record in records:
        name = record['distribution']
        pin = declared[name]
        dependency_revision = record['dependency_revision']
        if pin != dependency_revision:
            raise ValueError('Fixture does not match dependency revision')
        artifact_revision = record['artifact_revision']
        if not re.fullmatch('[0-9a-f]{40}', artifact_revision):
            raise ValueError('Fixture artifact revision must be the resolved git commit')
        entries = [p for p in lock['package'] if p['name'] == name]
        git = f'https://github.com/hyperme-sh/{name}.git?rev={dependency_revision}#{artifact_revision}'
        if len(entries) != 1 or entries[0]['version'] != record['version'] or entries[0]['source'] != {'git': git}:
            raise ValueError('Fixture does not match locked dependency')
        wheel, _info = verify_fixture_wheel(directory, record)
        wheels.append(wheel)
    return wheels


if __name__ == '__main__':
    print('\n'.join(str(p) for p in verify(sys.argv[1])))