import importlib.util
import json
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('verify_release_candidate', Path(__file__).resolve().parents[1] / 'scripts/verify_release_candidate.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def fixture(tmp_path):
    evidence = tmp_path / 'evidence.json'
    evidence.write_text(json.dumps({'version': '0.2.1', 'artifact_sha256': 'a' * 64}))
    manifest = tmp_path / 'release.json'
    data = {'schema_version': 1, 'line': '0.2', 'components': {'owner': {
        'version': '0.2.1',
        'artifact': {'kind': 'package', 'sha256': 'a' * 64, 'uri': 'urn:sha256:' + 'a' * 64},
    }}}
    return manifest, evidence, data


def test_accepts_exact_built_candidate(tmp_path):
    manifest, evidence, data = fixture(tmp_path)
    manifest.write_text(json.dumps(data))
    verifier.verify(manifest, evidence, 'owner')


@pytest.mark.parametrize('change', ['version','artifact','contract','owner','line','uri'])
def test_rejects_mismatched_candidate(tmp_path, change):
    manifest, evidence, data = fixture(tmp_path)
    c = data['components']['owner']
    if change == 'version': c['version'] = '0.2.2'
    if change == 'artifact': c['artifact']['sha256'] = 'b'*64
    if change == 'contract': c.update(contract='contract.json', contract_sha256='b' * 64)
    if change == 'owner': data['components']['other'] = data['components'].pop('owner')
    if change == 'line': data['line'] = '0.3'
    if change == 'uri': c['artifact']['uri'] = 'https://example.invalid/unverified'
    manifest.write_text(json.dumps(data))
    with pytest.raises(ValueError): verifier.verify(manifest, evidence, 'owner')
