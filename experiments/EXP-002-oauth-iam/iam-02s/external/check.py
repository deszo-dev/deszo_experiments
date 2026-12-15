"""Render a non-deployable, read-only MCP staging contract. No network calls."""

# ruff: noqa: E402
import argparse
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "iam-02"))
from stack import ROOT
from transport import READ, NS, VERSION, tools
from verify import secure, read
from mcp import types


def offline():
    spec = read(HERE / "staging.json")
    prm = read(HERE / "protected-resource.json")
    policy = read(HERE.parent / "profile.json")
    secure(
        spec["mode"] == "offline" and spec["registration"] == "pre_registered",
        "staging only",
    )
    for key in (
        "activation",
        "upstream_oidc",
        "publication",
        "real_accounts",
        "external_actions",
        "cimd",
        "dcr",
        "approval_received",
        "evidence_ready",
    ):
        secure(spec[key] is False, "offline controls")
    secure(
        prm
        == dict(
            resource="https://mcp.deszo.invalid/mcp",
            authorization_servers=["https://login.deszo.invalid/oidc"],
            bearer_methods_supported=["header"],
            scopes_supported=[READ],
        ),
        "resource contract",
    )
    secure(
        spec["required_checks"]
        == [
            "G1",
            "G2-IAM",
            "G2-MCP",
            "issuer_response",
            "transport_tls",
            "revocation_delivery",
            "test_identity_and_cost_approval",
            "cleanup_owner",
        ]
        and spec["after_use"]
        == [
            "disconnect_clients",
            "revoke_test_grants",
            "delete_disposable_tenant",
            "stop_ingress",
            "check_unreachable",
        ],
        "activation and cleanup conditions",
    )
    secure(set(spec["registration_inputs"]) == {"chat", "cli"}, "separate clients")
    for mode, settings in spec["registration_inputs"].items():
        secure(
            settings
            == dict(
                client_id=None,
                callback=None,
                max_seconds=policy["profiles"][mode]["seconds"],
            ),
            "no identifiers",
        )
        secure(
            policy["profiles"][mode]["rights"] == [READ]
            and policy["profiles"][mode]["targets"] == ["A"],
            "read only",
        )
    secure(VERSION == types.LATEST_PROTOCOL_VERSION == policy["mcp"], "MCP protocol")
    catalog = [x for x in tools() if x["name"] == "research_list"]
    secure(
        len(catalog) == 1
        and catalog[0]["annotations"]
        == {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
        and catalog[0]["_meta"]["securitySchemes"]
        == [dict(type="oauth2", scopes=[READ])],
        "scope",
    )
    server = {
        NS + "serverInfo": dict(name="deszo-synthetic", version=policy["revision"])
    }
    meta = dict(resultType="complete", cacheScope="private", ttlMs=0, _meta=server)
    discover = dict(supportedVersions=[VERSION], capabilities={"tools": {}}, **meta)
    items = dict(tools=catalog, **meta)
    types.DiscoverResult.model_validate(discover)
    types.ListToolsResult.model_validate(items)
    return {
        "server/discover": discover,
        "tools/list": items,
        "expected_object": read(ROOT / "iam-00/D0.json")["objects"][0]["id"],
    }


def verify(write=False):
    artifact = HERE / "read-only.json"
    contract = offline()
    secure(contract["expected_object"] == "a1", "D0")
    if write:
        artifact.write_text(
            json.dumps(contract, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    secure(read(artifact) == contract, "fixture drift")
    print("Offline contract OK. Activation BLOCKED. No P3 result.")


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("--write", action="store_true")
    verify(args.parse_args().write)
