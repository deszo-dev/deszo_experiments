"""Execute reader in an allowlisted temporary directory, with no lab imports."""

import sys
from pathlib import Path
import sysconfig

root = Path.cwd().resolve()
stdlib = Path(sysconfig.get_path("stdlib")).resolve()
allowed = {"reader.py", "source.py", "local.py", "catalog.json"}
log = []
denied = []


def hook(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system"):
        raise PermissionError("offline")
    if event == "open" and isinstance(args[0], str):
        path = Path(args[0]).resolve()
        if path.is_relative_to(stdlib):
            return
        if path.is_relative_to(root):
            rel = path.relative_to(root).as_posix()
            if path.parent == root / "__pycache__" and not path.exists():
                return
            if rel in allowed or path.parent in (root / "records", root / "objects"):
                log.append(rel)
                return
        denied.append(path.name)
        raise PermissionError("outside_minimal_store")


sys.addaudithook(hook)
sys.path.insert(0, str(root))
from local import encode
from reader import export

out = list(export(root))
sys.stdout.buffer.write(encode(dict(results=out, reads=log, denied=denied)))
