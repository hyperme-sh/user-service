"""Accept only reviewed non-secret coordinates in exact exported history bytes."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


def classify(rows, root, reviewed):
    expected = {}
    for row in reviewed:
        key = (row['file'], row['rule'], row['start'], row['end'])
        expected.setdefault(key, set()).add(row['sha256'])

    root = root.resolve()
    failures = []
    for row in rows:
        path = Path(os.path.abspath(row['File']))
        if path.parent != root:
            raise ValueError('Scanner path is outside exported objects')
        key = (path.name, row['RuleID'], row['StartLine'], row['EndLine'])
        if key in expected:
            # Only open files at reviewed coordinates. The export contains regular files.
            fd = os.open(root / key[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError('Expected a regular exported object')
                if hashlib.file_digest(stream, 'sha256').hexdigest() in expected[key]:
                    continue
        failures.append({'file': path.name, 'rule': row['RuleID'], 'line': row['StartLine']})
    return failures


if __name__ == '__main__':
    rows = json.load(sys.stdin)
    ledger = Path(__file__).resolve().parents[1] / '.github/workflows/history-scan-review.json'
    reviewed = json.loads(ledger.read_text())
    failures = classify(rows, Path(sys.argv[1]), reviewed)
    print(json.dumps({'reviewed_non_secret_matches': len(rows) - len(failures), 'unexpected': failures}))
    raise SystemExit(bool(failures))
