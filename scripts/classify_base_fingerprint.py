"""Accept only the official Python public signing fingerprint in image metadata."""
import hashlib
import json
import os
from pathlib import Path
import sys

FINGERPRINT = '7169605F62C751356D054A26A821E680E5FA6305'

def known(finding, layers):
    return (Path(os.path.abspath(finding['File'])) == layers / 'image-config.json'
            and finding['RuleID'] == 'generic-api-key'
            and finding.get('Secret') == FINGERPRINT)

def known_asset(row, layers, assets):
    path = Path(row['File']).resolve()
    try:
        relative = path.relative_to(layers.resolve())
    except ValueError:
        return False
    if len(relative.parts) < 2 or not relative.parts[0].isdigit() or not path.is_file():
        return False
    for asset in assets:
        if (relative.relative_to(relative.parts[0]).as_posix() == asset['path']
                and row['RuleID'] == asset['rule']
                and row['StartLine'] == asset['start'] and row['EndLine'] == asset['end']
                and row.get('Secret') in asset['symbols']
                and hashlib.sha256(path.read_bytes()).hexdigest() == asset['member_sha256']):
            return True
    return False


if __name__ == '__main__':
    rows = json.load(sys.stdin)
    layers = Path(sys.argv[1]).resolve()
    ledger = Path(__file__).resolve().parents[1] / '.github/workflows/reviewed-image-assets.json'
    assets = json.loads(ledger.read_text())
    source = [r for r in rows if known_asset(r, layers, assets)]
    unexpected = [r for r in rows if not known(r, layers) and r not in source]
    fingerprint_count = sum(known(r, layers) for r in rows)
    accepted = len(source)
    print(json.dumps({'public_source_matches': accepted,
                     'public_fingerprint_matches': fingerprint_count, 'unexpected': len(unexpected)}))
    for row in unexpected:
        print({k: row.get(k) for k in ('File', 'StartLine', 'RuleID')})
    raise SystemExit(bool(unexpected))
