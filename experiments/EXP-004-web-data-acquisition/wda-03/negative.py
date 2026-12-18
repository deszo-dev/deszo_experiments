"""Active negative controls. The archived receipts are checked separately without dependencies."""

from common import Path, check, sha, save
from run import batch
import io
from pypdf import PdfWriter
from pdf_adapter import validate as pdf_check
from web_adapter import decode


def failure(action, reason):
    try:
        action()
    except (ValueError, PermissionError) as e:
        check(str(e) == reason, f"{reason}: {e}")
        return str(e)
    raise AssertionError(reason)


def controls():
    out = {}
    stream = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=200)
    writer.encrypt("synthetic-fixture")
    writer.write(stream)
    for label, payload, reason in [
        (
            "disguised",
            Path("../wda-01/fixtures/table.dat").read_bytes(),
            "mime_mismatch",
        ),
        (
            "broken",
            Path("../wda-01/fixtures/sample.pdf").read_bytes()[:480],
            "damaged_pdf",
        ),
        ("locked", stream.getvalue(), "password_required"),
    ]:
        out[label] = failure(lambda: pdf_check(payload), reason)
    out["encoding"] = failure(
        lambda: decode(b"<meta charset=utf-8><meta charset=windows-1251>"),
        "encoding_conflict",
    )
    req = [
        dict(id="table", engine="lxml"),
        dict(id="update", engine="lxml"),
        dict(id="table", engine="lxml"),
        dict(id="table", engine="lxml", variant=1),
    ]
    logs = batch("lxml", req)
    a, b, c, d = [row[1]["record"] for row in logs]
    check(
        a == c
        and a["version_id"] != b["version_id"]
        and a["representation"]["id"] != d["representation"]["id"],
        "identity",
    )
    proof = Path(".temp/dev/0-html-lxml.json.gz")
    before = sha(proof.read_bytes())
    cancelled = batch("probe", [dict(probe="hang")], timeout=2)[0]
    check(
        cancelled[1]["error"] == "timeout"
        and cancelled[0]["remaining"] == 0
        and cancelled[0]["processes"] > 1,
        "cancel",
    )
    check(sha(proof.read_bytes()) == before, "after_cancel")
    save(
        "checks/active.json.gz",
        dict(
            failures=out,
            identity=logs,
            cancel=cancelled,
            prior=before,
            after=sha(proof.read_bytes()),
        ),
    )


if __name__ == "__main__":
    controls()
