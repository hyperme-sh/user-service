"""Runtime imports and dependency provenance belong to installed distributions."""
from importlib.metadata import distribution
from importlib.util import find_spec
import json
import re
import hashlib
import os
from pathlib import Path
import tomllib
from urllib.parse import parse_qs, urlsplit
import pytest



def assert_private_provenance(name, revision, locked_revision=None, repository=None):
    installed = distribution(name)
    direct = json.loads(installed.read_text('direct_url.json'))
    fixture_manifest = os.environ.get('DEPENDENCY_FIXTURE_MANIFEST')
    if not fixture_manifest:
        vcs = direct['vcs_info']
        assert direct['url'] == repository
        assert vcs['commit_id'] == locked_revision
        assert vcs.get('requested_revision') in {revision, locked_revision}
        return
    manifest = Path(fixture_manifest)
    records = json.loads(manifest.read_text())['dependencies']
    record, = [r for r in records if r['distribution'] == name]
    assert record['artifact_revision'] == revision
    wheel = manifest.parent / record['wheel']
    assert wheel.resolve().is_relative_to(manifest.parent.resolve())
    assert installed.version == record['version']
    assert direct['url'] == wheel.resolve().as_uri()
    assert 'archive_info' in direct and 'vcs_info' not in direct
    # uv records local wheels with empty archive_info; hash the exact verified
    # fixture rather than inventing VCS provenance for a wheel installation.
    assert hashlib.sha256(wheel.read_bytes()).hexdigest() == record['sha256']


def test_runtime_layout_and_exact_private_dependencies():
    package = distribution('user-service')
    assert find_spec('user_service.app').origin.endswith('/user_service/app.py')
    lock = tomllib.loads((Path(__file__).resolve().parents[1] / 'uv.lock').read_text())
    sources = {entry['name']: entry['source']['git'] for entry in lock['package']
               if 'git' in entry['source']}
    fixture_manifest = os.environ.get('DEPENDENCY_FIXTURE_MANIFEST')
    pins = set()
    for requirement in package.requires:
        match = re.fullmatch(
            r'([\w-]+) @ git\+(https://github.com/hyperme-sh/[^@]+)@((?:v\d+\.\d+\.\d+|[0-9a-f]{40}))',
            requirement,
        )
        if match:
            name, repository, pin = match.groups()
            source = urlsplit(sources[name])
            assert source._replace(query='', fragment='').geturl() == repository
            assert parse_qs(source.query)['rev'] == [pin]
            assert re.fullmatch('[0-9a-f]{40}', source.fragment)
            if fixture_manifest:
                assert_private_provenance(name, source.fragment)
            else:
                assert_private_provenance(name, pin, source.fragment, repository)
            pins.add(name)
    assert {'auth-service', 'controlplane-core', 'controlplane-db', 'controlplane-identity', 'controlplane-tenancy'} <= pins


def test_flags_are_opt_in_by_default(monkeypatch):
    from controlplane_identity.account_lifecycle import enforcement_enabled
    monkeypatch.delenv('ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED', raising=False)
    assert enforcement_enabled() is False


@pytest.mark.parametrize(('requested', 'commit', 'matches_lock'), [
    ('v0.2.5', 'a' * 40, True),
    ('a' * 40, 'a' * 40, True),
    ('v0.2.5', 'b' * 40, False),
    ('b' * 40, 'b' * 40, False),
])
def test_vcs_provenance_preserves_the_frozen_commit(monkeypatch, requested, commit, matches_lock):
    from types import SimpleNamespace
    repository = 'https://github.com/hyperme-sh/auth-service.git'
    direct = {
        'url': repository,
        'vcs_info': {'requested_revision': requested, 'commit_id': commit},
    }
    monkeypatch.delenv('DEPENDENCY_FIXTURE_MANIFEST', raising=False)
    monkeypatch.setitem(assert_private_provenance.__globals__, 'distribution',
                        lambda _: SimpleNamespace(read_text=lambda _: json.dumps(direct)))
    if not matches_lock:
        with pytest.raises(AssertionError):
            assert_private_provenance('auth-service', 'v0.2.5', 'a' * 40, repository)
    else:
        assert_private_provenance('auth-service', 'v0.2.5', 'a' * 40, repository)


@pytest.mark.parametrize('tamper', ['none', 'digest', 'revision', 'url'])
def test_fixture_provenance_remains_bound_to_exact_wheel(tmp_path, monkeypatch, tamper):
    from types import SimpleNamespace
    wheel = tmp_path/'example-0.1.0-py3-none-any.whl'
    wheel.write_bytes(b'provenance test fixture')
    record = dict(distribution='example', version='0.1.0',
                  dependency_revision='a'*40, artifact_revision='a'*40,
                  wheel=wheel.name, sha256=hashlib.sha256(wheel.read_bytes()).hexdigest())
    direct = dict(url=wheel.as_uri(), archive_info={})
    if tamper == 'digest': record['sha256'] = 'b'*64
    if tamper == 'revision': record['artifact_revision'] = 'b'*40
    if tamper == 'url': direct['url'] = (tmp_path/'other.whl').as_uri()
    manifest = tmp_path/'manifest.json'
    manifest.write_text(json.dumps({'dependencies': [record]}))
    monkeypatch.setenv('DEPENDENCY_FIXTURE_MANIFEST', str(manifest))
    monkeypatch.setitem(assert_private_provenance.__globals__, 'distribution',
                        lambda _: SimpleNamespace(version='0.1.0', read_text=lambda _: json.dumps(direct)))
    if tamper == 'none': assert_private_provenance('example', 'a'*40)
    else:
        with pytest.raises(AssertionError): assert_private_provenance('example', 'a'*40)
