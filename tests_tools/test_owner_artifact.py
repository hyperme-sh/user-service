import hashlib
import importlib.util
import io
from pathlib import Path
import zipfile

import pytest

spec = importlib.util.spec_from_file_location('owner', Path(__file__).resolve().parents[1]/'scripts/owner_artifact.py')
owner = importlib.util.module_from_spec(spec); spec.loader.exec_module(owner)


def wheel(directory, distribution, version='0.1.0', runtime=b'pass\n'):
    package = owner.PACKAGES[distribution]
    path = directory/f'{package}-{version}-py3-none-any.whl'
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr(f'{package}/__init__.py', runtime)
        z.writestr(f'{package}-{version}.dist-info/METADATA', f'Name: {distribution}\nVersion: {version}\n')
    return path


def pair(directory):
    for distribution in owner.PACKAGES:
        wheel(directory, distribution)


def test_candidate_identifies_the_whole_tested_user_wheel(tmp_path):
    pair(tmp_path)
    user_wheel = next(tmp_path.glob('user_service-*.whl'))
    first = owner.build(tmp_path).read_bytes()
    assert owner.build(tmp_path).read_bytes() == first
    original = owner.inspect(first)
    assert original == {
        'schema_version': 1, 'version': '0.1.0',
        'artifact_sha256': hashlib.sha256(user_wheel.read_bytes()).hexdigest(),
    }

    wheel(tmp_path, 'operator-ban-store', runtime=b'changed companion\n')
    changed_companion = owner.build(tmp_path).read_bytes()
    assert first != changed_companion
    assert owner.inspect(changed_companion) == original

    wheel(tmp_path, 'user-service', runtime=b'changed service\n')
    updated = owner.inspect(owner.build(tmp_path).read_bytes())
    assert updated['artifact_sha256'] == hashlib.sha256(user_wheel.read_bytes()).hexdigest()
    assert updated['artifact_sha256'] != original['artifact_sha256']


@pytest.mark.parametrize('case', ['missing', 'extra', 'mixed', 'filename', 'identity', 'unsafe', 'duplicate'])
def test_invalid_owner_bundle_rejected(tmp_path, case):
    pair(tmp_path)
    if case == 'missing': next(tmp_path.glob('user_service*')).unlink()
    elif case == 'extra': (tmp_path/'extra.whl').write_bytes(b'bad')
    elif case == 'mixed':
        next(tmp_path.glob('user_service*')).unlink(); wheel(tmp_path, 'user-service', '0.24.0')
    elif case == 'filename': next(tmp_path.glob('user_service*')).rename(tmp_path/'user_service-0.24.0-py3-none-any.whl')
    else:
        path = next(tmp_path.glob('user_service*'))
        with zipfile.ZipFile(path, 'a') as z:
            if case == 'identity': z.writestr('user_service-0.1.0.dist-info/METADATA', 'Name: wrong\nVersion: 0.1.0\n')
            elif case == 'unsafe': z.writestr('user_service/../escape', b'bad')
            else: z.writestr('user_service/__init__.py', b'bad')
    with pytest.raises(ValueError): owner.build(tmp_path)


def test_outer_duplicate_rejected(tmp_path):
    pair(tmp_path)
    path = owner.build(tmp_path)
    with zipfile.ZipFile(path, 'a') as z:
        z.writestr(z.namelist()[0], b'bad')
    with pytest.raises(ValueError): owner.inspect(path.read_bytes())


def test_current_source_qualification_does_not_rewrite_prior_candidate(tmp_path):
    import json
    from test_release_candidate import verifier
    pair(tmp_path)
    archive = owner.build(tmp_path)
    old = tmp_path / 'historical'
    owner.qualify(archive, old, 'a' * 40)
    retained = {p.name: p.read_bytes() for p in old.iterdir()}
    wheel(tmp_path, 'user-service', runtime=b'new configured host enrollment\n')
    archive = owner.build(tmp_path)
    current = tmp_path / 'current'
    owner.qualify(archive, current, 'b' * 40)
    verifier.verify(current / 'release.json', current / 'evidence.json', 'user-service')
    manifest = json.loads((current / 'release.json').read_text())
    assert manifest['source_sha'] == 'b' * 40
    assert manifest['stable_release'] is False and manifest['purpose'] == 'artifact-qualification'
    assert {p.name: p.read_bytes() for p in old.iterdir()} == retained
    with pytest.raises(ValueError, match='artifact differs'):
        verifier.verify(old / 'release.json', current / 'evidence.json', 'user-service')
    with pytest.raises(FileExistsError):
        owner.qualify(archive, current, 'c' * 40)


def test_qualification_requires_source_before_writing(tmp_path):
    pair(tmp_path)
    with pytest.raises(ValueError, match='source revision'):
        owner.qualify(owner.build(tmp_path), tmp_path / 'invalid', 'main')
    assert not (tmp_path / 'invalid').exists()


def test_qualification_stays_outside_flat_publisher_inventory(tmp_path):
    dist = tmp_path / 'dist'
    dist.mkdir()
    pair(dist)
    archive = owner.build(dist)
    qualification = tmp_path / 'qualification'
    owner.qualify(archive, qualification, 'a' * 40)
    (dist / 'runtime-image.json').write_text('{"isolated_fixture":true}')
    owner.verify_delivery(dist)
    assert not (dist / 'qualification').exists()
    assert (qualification / 'release.json').is_file()
    # Reproduce the old upload layout: strict producer validation must refuse.
    (dist / 'qualification').mkdir()
    (dist / 'qualification' / 'release.json').write_text('{}')
    with pytest.raises(ValueError, match='flat regular files'):
        owner.verify_delivery(dist)


@pytest.mark.parametrize('case', ['empty', 'symlink', 'reserved', 'invalid'])
def test_publisher_inventory_refuses_unsafe_entries(tmp_path, case):
    if case == 'symlink':
        (tmp_path / 'target.whl').write_bytes(b'fixture')
        (tmp_path / 'link.whl').symlink_to('target.whl')
    elif case == 'reserved':
        (tmp_path / 'release-manifest.json').write_text('{}')
    elif case == 'invalid':
        (tmp_path / 'bad name.whl').write_bytes(b'fixture')
    with pytest.raises(ValueError, match='flat regular files'):
        owner.verify_delivery(tmp_path)


def test_pr_and_main_retention_separate_qualification_from_delivery():
    root = Path(__file__).resolve().parents[1]
    for name in ('preparation', 'service'):
        workflow = (root / '.github/workflows' / (name + '.yml')).read_text()
        assert 'qualified="$OWNER_QUALIFICATION_DIR"' in workflow
        assert 'qualified="$SERVICE_ARTIFACT_DIR/qualification"' not in workflow
        assert 'Remove job-local qualification output' in workflow
        if name == "preparation":
            assert "upload-artifact" not in workflow
        else:
            assert workflow.count("upload-artifact") == 1
            assert "path: ${{ steps.runtime_export.outputs.dir }}/runtime.tar" in workflow
        assert 'verify-delivery "$SERVICE_ARTIFACT_DIR"' in workflow
        assert '- name: Retain validated owner artifacts' not in workflow
        assert 'name: tested-dist' not in workflow
        assert 'name: prepared-dist' not in workflow
        assert workflow.index('verify-delivery "$SERVICE_ARTIFACT_DIR"') < workflow.index('Remove job-local qualification output')


def test_build_leaves_an_existing_archive_target_untouched(tmp_path):
    pair(tmp_path)
    target = tmp_path / 'existing.txt'
    target.write_bytes(b'keep original bytes')
    archive = tmp_path / 'user_service-0.1.0.owner.zip'
    archive.symlink_to(target.name)

    assert owner.build(tmp_path) == archive
    assert not archive.is_symlink()
    assert target.read_bytes() == b'keep original bytes'
    owner.inspect(archive.read_bytes())


def test_export_refuses_linked_archive_input(tmp_path):
    pair(tmp_path)
    archive = owner.build(tmp_path)
    link = tmp_path / 'linked.owner.zip'
    link.symlink_to(archive.name)

    with pytest.raises(OSError):
        owner.export(link, tmp_path / 'exported')
    assert not (tmp_path / 'exported').exists()


def test_owner_artifact_input_is_bounded_before_reading(tmp_path):
    artifact = tmp_path / 'artifact'
    artifact.write_bytes(b'owner')
    assert owner.read_regular(artifact, limit=5) == b'owner'
    with pytest.raises(ValueError, match='size limit'):
        owner.read_regular(artifact, limit=4)
    with pytest.raises(ValueError, match='regular owner artifact'):
        owner.read_regular(tmp_path)


def test_build_requires_an_owner_controlled_directory(tmp_path):
    dist = tmp_path / 'dist'
    dist.mkdir(mode=0o700)
    pair(dist)
    alias = tmp_path / 'alias'
    alias.symlink_to(dist, target_is_directory=True)
    with pytest.raises(OSError):
        owner.build(alias)
    dist.chmod(0o770)
    with pytest.raises(ValueError, match='owner-controlled'):
        owner.build(dist)
    assert not list(dist.glob('*.owner.zip'))


@pytest.fixture
def job_directories(tmp_path, monkeypatch):
    artifacts = tmp_path / 'dist'
    artifacts.mkdir(mode=0o700)
    qualification = tmp_path / 'qualification'
    monkeypatch.setenv('SERVICE_ARTIFACT_DIR', str(artifacts))
    monkeypatch.setenv('OWNER_QUALIFICATION_DIR', str(qualification))
    return artifacts, qualification


def test_cli_preserves_job_archive_and_qualification_contract(job_directories, capsys):
    artifacts, qualification = job_directories
    pair(artifacts)

    owner.main(['build', str(artifacts)])
    archive = Path(capsys.readouterr().out.strip())
    assert archive == artifacts / 'user_service-0.1.0.owner.zip'
    owner.main(['qualify', str(archive), str(qualification), 'a' * 40])
    owner.main(['verify-delivery', str(artifacts)])

    assert {path.name for path in qualification.iterdir()} == {'release.json', 'evidence.json'}
    assert owner.inspect(archive.read_bytes())['version'] == '0.1.0'


@pytest.mark.parametrize('command', ['build', 'verify-delivery'])
def test_cli_rejects_other_artifact_directories(job_directories, command):
    artifacts, _ = job_directories
    other = artifacts.with_name('other')
    other.mkdir()
    pair(other)

    with pytest.raises(SystemExit, match='2'):
        owner.main([command, str(other)])
    assert not list(other.glob('*.owner.zip'))


def test_cli_export_rejects_archives_outside_job_directory(job_directories):
    artifacts, qualification = job_directories
    other = artifacts.with_name('other')
    other.mkdir()
    pair(other)
    archive = owner.build(other)

    with pytest.raises(ValueError, match='configured artifact directory'):
        owner.main(['export', str(archive), str(qualification)])
    assert not qualification.exists()


def test_cli_export_rejects_archive_symlink_and_other_output_directory(job_directories):
    artifacts, qualification = job_directories
    pair(artifacts)
    archive = owner.build(artifacts)
    link = artifacts / 'linked.owner.zip'
    link.symlink_to(archive.name)
    other = qualification.with_name('other')

    with pytest.raises(OSError):
        owner.main(['export', str(link), str(qualification)])
    with pytest.raises(SystemExit, match='2'):
        owner.main(['export', str(archive), str(other)])
    assert not qualification.exists()
    assert not other.exists()
