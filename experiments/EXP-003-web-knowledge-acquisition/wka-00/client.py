"""Local Codex transport. Neither the account response nor the configuration is logged."""
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT.parent / ".local"
BIN = shutil.which("codex.exe") or shutil.which("codex")
MODEL, EFFORT = "gpt-6.3-astra", "medium"
OFF = ("apps", "plugins", "remote_plugin", "hooks", "browser_use", "in_app_browser",
       "browser_use_external", "computer_use", "shell_tool", "shell_snapshot",
       "code_mode", "multi_agent", "multi_agent_v2", "view_image",
       "image_generation", "memories", "skill_mcp_dependency_install")
SITES = {"H": "www.debian.org", "N": "www.debian.org", "P": "nvlpubs.nist.gov"}


def environment():
    env = os.environ.copy()
    for k in ("OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL",
              "CODEX_THREAD_ID", "CODEX_INTERNAL_ORIGINATOR_OVERRIDE"):
        env.pop(k, None)
    return env


def config(mode, doc, standalone):
    # Read only server IDs for disabling. Do not copy the user's config or auth.
    path = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")) / "config.toml"
    settings = tomllib.loads(path.read_text("utf-8-sig")) if path.exists() else {}
    if settings.get("openai_base_url") or settings.get("model_provider", "openai") != "openai":
        raise ValueError("Check provider before starting")
    result = {f"features.{f}": False for f in OFF}
    result["features.code_mode_host"] = True
    result["features.standalone_web_search"] = standalone
    for name in settings.get("mcp_servers", {}):
        if not re.fullmatch(r"[\w-]+", name):
            raise ValueError("MCP id cannot be safely disabled")
        result[f"mcp_servers.{name}.enabled"] = False
    result.update({"web_search": mode, "model": MODEL, "model_reasoning_effort": EFFORT,
                   "sandbox_mode": "read-only", "approval_policy": "never",
                   "tools.web_search.allowed_domains": [SITES[doc]],
                   "model_provider": "openai", "forced_login_method": "chatgpt",
                   "history.persistence": "none", "project_doc_max_bytes": 0})
    return result


def flags(opts, ignore=False):
    return [v for k, val in opts.items() if not (ignore and k.startswith("mcp_servers."))
            for v in ("-c", f"{k}={json.dumps(val)}")]


def start(args, cwd):
    return subprocess.Popen([BIN, *args], cwd=cwd, env=environment(),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


@contextlib.contextmanager
def process(args, cwd):
    child = start(args, cwd)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait()
        child.stdin.close()
        child.stdout.close()


class RPC:
    def __init__(self, p, experimental=False):
        self.proc, self.seq = p, 0
        self.event = lambda msg: None
        self.call("initialize", {"clientInfo": {"name": "wka_lab", "title": "WKA", "version": "0.1"},
                                 "capabilities": {"experimentalApi": experimental}})
        self.send({"method": "initialized", "params": {}})

    def send(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def receive(self):
        line = self.proc.stdout.readline()
        if not line:
            raise EOFError("App Server closed the stream")
        msg = json.loads(line)
        if "method" in msg and "id" in msg:
            self.send({"id": msg["id"], "error": {"code": -32601, "message": "No client tools"}})
            raise RuntimeError("Unexpected server request")
        if "method" in msg:
            self.event(msg)
        return msg

    def call(self, method, data):
        self.seq += 1
        self.send({"method": method, "id": self.seq, "params": data})
        while True:
            msg = self.receive()
            if msg.get("id") == self.seq:
                if "error" in msg:
                    raise RuntimeError(f'{method}: {msg["error"].get("code")}')
                return msg["result"]

    def pages(self, method, **kwargs):
        while True:
            page = self.call(method, kwargs)
            yield from page["data"]
            if not page.get("nextCursor"):
                return
            kwargs["cursor"] = page["nextCursor"]


def inspect(rpc, cwd, tid=None):
    cfg = rpc.call("config/read", {"cwd": str(cwd), "includeLayers": False})["config"]
    args = {"threadId": tid} if tid else {}
    features = {i["name"]: i["enabled"] for i in rpc.pages("experimentalFeature/list", **args)}
    servers = list(rpc.pages("mcpServerStatus/list", **args))
    disabled = {name for name, c in cfg.get("mcp_servers", {}).items() if c.get("enabled") is False}
    account = rpc.call("account/read", {"refreshToken": False}).get("account") or {}
    return dict(mode=cfg.get("web_search"), domain=(cfg.get("tools") or {}).get("web_search"),
                model=cfg.get("model"), effort=cfg.get("model_reasoning_effort"),
                auth=account.get("type"), provider=cfg.get("model_provider"),
                enabled=[f for f in OFF if features.get(f)], unlisted=[f for f in OFF if f not in features],
                standalone=features.get("standalone_web_search"), local_host=features.get("code_mode_host"),
                unknown_mcp_status=sum(s.get("runtimeStatus") is None for s in servers),
                unexpected_mcp=sum(s.get("name") not in disabled or
                                   s.get("runtimeStatus") not in (None, "disabled", "notStarted")
                                   or bool(s.get("resources") or s.get("resourceTemplates")) for s in servers),
                configured_mcp=sum(s.get("enabled", True) for s in cfg.get("mcp_servers", {}).values()),
                tools=sum(len(s.get("tools", {})) for s in servers))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="wka-preflight-") as cwd:
        with process(["app-server", "--stdio", *flags(config("live", "H", False))], cwd) as p:
            rpc = RPC(p)
            print(inspect(rpc, cwd))
            print([(m["id"], [e["reasoningEffort"] for e in m["supportedReasoningEfforts"]])
                   for m in rpc.pages("model/list") if m["id"] == MODEL])
