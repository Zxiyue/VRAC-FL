from pathlib import Path
import hashlib
base = Path(__file__).resolve().parent
for line in (base/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
    expected,name=line.split('  ',1)
    assert hashlib.sha256((base/name).read_bytes()).hexdigest()==expected,name
print('PASS: all release files match SHA256SUMS')
