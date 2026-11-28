"""Print submission arguments for a commit containing the current bundle."""
import hashlib
import json
import re
import sys
from pathlib import Path
commit = sys.argv[1]
if re.fullmatch('[0-9a-f]{40}', commit) is None:
    raise ValueError('A full lowercase Git commit SHA is required')
body = (Path(__file__).parents[1] / 'evidence/bundle.json').read_bytes()
print(json.dumps(dict(commit=commit, sha256=hashlib.sha256(body).hexdigest(), byte_length=len(body)), indent=2))
