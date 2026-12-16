"""Workspace-only observer. No stdout or edits to the result."""
import hashlib
import json
from pathlib import Path
import re
import sys


def digest(t):
    return hashlib.sha256(t.encode()).hexdigest()


def observe(item):
    tool = item.get('toolCall') or {}
    result = item.get('result')
    text = result if isinstance(result, str) else ''
    return dict(step=item.get('stepIdx'), name=tool.get('name'),
                state=('absent' if 'result' not in item else 'null' if result is None
                       else 'empty' if not text else 'present'),
                payload=None if result is None else dict(bytes=len(text.encode()),sha256=digest(text)),
                error=bool(item.get('error') or item.get('isError')),
                urls=re.findall(r'https?://[^\s<>"\]\[()]+',text),
                truncated=bool(re.search(r'(?i)\[truncated\]|output truncated',text)))


if __name__ == '__main__':
    row = observe(json.loads(sys.stdin.buffer.read(4194304)))
    with Path(__file__).with_name('observer.jsonl').open('ab') as out:
        out.write((json.dumps(row)+'\n').encode())
