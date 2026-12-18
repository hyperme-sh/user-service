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



def assert_private_provenance(name, revision, *, locked_commit=None):
    installed = distribution(name)
    direct = json.loads(installed.read_text('direct_url.json'))
    fixture_manifest = os.environ.get('DEPENDENCY_FIXTURE_MANIFEST')
    if not fixture_manifest:
        vcs = direct['vcs_info']
        assert vcs['commit_id'] == (locked_commit or revision)
        assert vcs.get('requested_revision') in (revision, vcs['commit_id'])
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


def locked_git_revision(source, declared_pin, override=None):
    git_source = urlsplit(source)
    assert re.fullmatch('[0-9a-f]{40}', git_source.fragment)
    if override is None:
        expected_pin = declared_pin
    else:
        # uv records overrides separately from the wheel's declared requirement.
        # A different pin must select the exact locked commit in the same repository.
        override_source = urlsplit(override)
        assert override_source._replace(query='', fragment='') == git_source._replace(
            query='', fragment=''
        )
        override_pin, = parse_qs(override_source.query)['rev']
        assert override_pin in (declared_pin, git_source.fragment)
        expected_pin = override_pin
    assert parse_qs(git_source.query)['rev'] == [expected_pin]
    return expected_pin, git_source.fragment


def test_runtime_layout_and_exact_private_dependencies():
    package = distribution('user-service')
    assert find_spec('user_service.app').origin.endswith('/user_service/app.py')
    # Each direct private dependency is immutable and agrees with the package
    # actually installed, including dependencies selected transitively by core.
    pins = {}
    fixture_manifest = os.environ.get('DEPENDENCY_FIXTURE_MANIFEST')
    if fixture_manifest:
        records = json.loads(Path(fixture_manifest).read_text())['dependencies']
    else:
        lock = Path(__file__).resolve().parents[1] / 'uv.lock'
        locked = tomllib.loads(lock.read_text())
        locked_packages = locked['package']
        overrides = {
            item['name']: item['git']
            for item in locked.get('manifest', {}).get('overrides', [])
        }
    for requirement in package.requires:
        match = re.match(
            r'([\w-]+) @ git\+https://github.com/hyperme-sh/[^@]+@((?:v\d+\.\d+\.\d+|[0-9a-f]{40}))(?:#.*)?$',
            requirement,
        )
        if match:
            name, pin = match.groups()
            if fixture_manifest:
                record, = [r for r in records if r['distribution'] == name]
                assert_private_provenance(name, record['artifact_revision'])
                pins[name] = record['artifact_revision']
            else:
                dependency, = [p for p in locked_packages if p['name'] == name]
                revision, commit = locked_git_revision(
                    dependency['source']['git'], pin, overrides.get(name),
                )
                assert_private_provenance(name, revision, locked_commit=commit)
                pins[name] = commit
    assert {'auth-service', 'controlplane-core', 'controlplane-db', 'controlplane-identity', 'controlplane-tenancy'} <= pins.keys()


def test_git_override_requires_matching_repository_and_exact_commit():
    repo = 'https://github.com/hyperme-sh/controlplane-tenancy.git'
    commit = 'a' * 40
    source = f'{repo}?rev={commit}#{commit}'
    assert locked_git_revision(source, 'v0.14.0', f'{repo}?rev={commit}') == (commit, commit)
    for override in (None, f'{repo}?rev=v0.14.0', f'{repo}?rev={"b" * 40}',
                     f'{repo.replace("tenancy", "identity")}?rev={commit}'):
        with pytest.raises(AssertionError):
            locked_git_revision(source, 'v0.14.0', override)


def test_override_can_repeat_the_declared_tag_only_when_the_lock_agrees():
    repo = 'https://github.com/hyperme-sh/controlplane-identity.git'
    commit = 'a' * 40
    override = f'{repo}?rev=v0.16.1'
    source = f'{override}#{commit}'
    assert locked_git_revision(source, 'v0.16.1', override) == ('v0.16.1', commit)
    with pytest.raises(AssertionError):
        locked_git_revision(source, 'v0.16.0', override)


def test_flags_are_opt_in_by_default(monkeypatch):
    from controlplane_identity.account_lifecycle import enforcement_enabled
    monkeypatch.delenv('ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED', raising=False)
    assert enforcement_enabled() is False


@pytest.mark.parametrize(('requested', 'commit', 'accepted'), [
    ('v1.0.0', 'a' * 40, True),
    ('a' * 40, 'a' * 40, True),
    ('v1.0.0', 'b' * 40, False),
    ('v2.0.0', 'a' * 40, False),
])
def test_git_provenance_requires_the_locked_commit(monkeypatch, requested, commit, accepted):
    from types import SimpleNamespace
    direct = {'vcs_info': {'requested_revision': requested, 'commit_id': commit}}
    monkeypatch.delenv('DEPENDENCY_FIXTURE_MANIFEST', raising=False)
    monkeypatch.setitem(assert_private_provenance.__globals__, 'distribution',
                        lambda _: SimpleNamespace(read_text=lambda _: json.dumps(direct)))
    if accepted:
        assert_private_provenance('example', 'v1.0.0', locked_commit='a' * 40)
    else:
        with pytest.raises(AssertionError):
            assert_private_provenance('example', 'v1.0.0', locked_commit='a' * 40)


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
