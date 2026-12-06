"""Bind a declared release candidate to the artifact built by package CI."""
import argparse
import json
import re
from pathlib import Path


def verify(manifest, evidence, owner):
    manifest, evidence = map(Path, (manifest, evidence))
    bundle = json.loads(manifest.read_text())
    built = json.loads(evidence.read_text())
    def require(condition, message):
        if not condition:
            raise ValueError(message)
    require(bundle.get('schema_version') == 1, 'Unsupported candidate schema')
    require(set(bundle.get('components', {})) == {owner}, 'Wrong candidate component')
    candidate = bundle['components'][owner]
    require(set(candidate) == {'version', 'artifact'}, 'Candidate must contain only version and whole-wheel identity')
    require(candidate['version'] == built['version'], 'Candidate version differs from built wheel')
    require(bundle['line'] == built['version'].rsplit('.', 1)[0], 'Candidate line differs from built wheel')
    digest = built['artifact_sha256']
    require(re.fullmatch(r'[a-f0-9]{64}', digest), 'Expected a SHA-256 digest of the built wheel')
    artifact = candidate['artifact']
    require(artifact.get('sha256') == digest, 'Candidate artifact differs from built wheel')
    require(artifact == {'kind': 'package', 'sha256': digest, 'uri': 'urn:sha256:' + digest},
            'Candidate must identify exact built bytes by digest')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['manifest', 'evidence', 'owner']:
        parser.add_argument(name)
    args = parser.parse_args()
    verify(args.manifest, args.evidence, args.owner)
    print('Candidate version and digest match the tested User wheel')
