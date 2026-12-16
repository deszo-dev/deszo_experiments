"""Local resource-server policy and bounded checks on an isolated, synthetic realm."""

from copy import copy
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
import time
import subprocess
import jwt

from checks import Flow, require, status, token_json
from provider_v1 import Browser, CFG, DISCOVERY, lab, providers, resource
from read_gateway import ReadHandler, Verify
from transport import A, B, Cache, READ, challenge

FOREIGN = lab.UP + "/realms/foreign"
DUMMY_CB = CFG["clients"]["codex"]["alternate"]


def configure(stack):
    require(
        stack.run_id.startswith("iamv1kc-short-")
        and stack.issuer == lab.AS + "/realms/lab",
        "d0_only",
    )
    # An independent relying party in a third upstream realm. Never added as a broker.
    client = providers.kc_client("d0-foreign", None, [DUMMY_CB])
    lab.write(
        stack.path / "idp" / "foreign-realm.json",
        dict(
            realm="foreign",
            sslRequired="all",
            enabled=True,
            users=[providers.user(stack, "u4")],
            clients=[client],
        ),
    )
    return {
        "extra_fixture": "foreign upstream realm for valid foreign ID and AT only",
        "as_changes": False,
    }


def denied(call):
    try:
        call()
    except jwt.InvalidTokenError:
        return True
    return False


def access_purpose(claims):
    return (
        claims.get("typ") == "Bearer"
        and claims.get("token_use") in (None, "access")
        and "at_hash" not in claims
        and "c_hash" not in claims
    )


class Strict(Verify):
    """Additional explicit purpose decision even for a signed token with the expected audience."""

    def identity(self, raw, uri):
        claims = jwt.decode(
            raw,
            self.signing_key(raw),
            algorithms=["RS256"],
            issuer=self.issuer,
            audience=uri,
            options={"require": ["sub", "typ", "iat", "exp", "azp"]},
        )
        if not access_purpose(claims):
            raise jwt.InvalidTokenError("purpose")
        return super().identity(raw, uri)


def foreign_pair(d):
    md = d.lab.ready(FOREIGN + DISCOVERY, 40)
    require(
        md["issuer"] == FOREIGN
        and all(
            md[k].startswith(FOREIGN + "/")
            for k in ("jwks_uri", "token_endpoint", "authorization_endpoint")
        ),
        "foreign_metadata",
    )
    upstream = copy(d.lab)
    upstream.resource = False
    upstream.issuer = FOREIGN
    upstream.clients = {"codex": "d0-foreign"}
    upstream.redirect = {"codex": DUMMY_CB}
    rp = Browser(upstream, md)
    rp.keys = d.lab.call("GET", md["jwks_uri"]).json()["keys"]
    flow = Flow(rp, "codex", scope="openid")
    ctx = d.context()
    page = ctx.new_page()
    page.goto(d.s.endpoint(flow))
    require(page.url.startswith(FOREIGN + "/"), "idp_origin")
    page.locator("#username").fill("u4")
    page.locator("#password").fill(d.lab.users["u4"])
    page.locator("#kc-login").click()
    page.wait_for_url("**/done")
    require(flow.callback.get("iss") == FOREIGN, "foreign_issuer")
    r = flow.exchange()
    require(r.status_code == 200, "foreign_exchange")
    pair = r.json()
    proof = rp.verify(pair["id_token"], "d0-foreign", flow.nonce)
    raw = pair["access_token"]
    key = next(
        k for k in rp.keys if k.get("kid") == jwt.get_unverified_header(raw)["kid"]
    )
    public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
    at = jwt.decode(
        raw,
        public,
        algorithms=["RS256"],
        issuer=FOREIGN,
        options={"verify_aud": False, "require": ["exp", "iat", "sub"]},
    )
    require(
        at["azp"] == "d0-foreign" and at["sub"] == proof["sub"] and access_purpose(at),
        "foreign_pair",
    )
    # Provenance check only. The RS below never disables audience validation.
    return pair, rp.keys, public


def validate(d, chat, control):
    o = d.note("foreign")
    pair, external, other_key = foreign_pair(d)
    o.update(real_local_issuer=True, independent_keys=True, subject_pair_checked=True)
    before = d.server.reads
    for k, raw, uri in (
        ("foreign_at", pair["access_token"], A),
        ("foreign_id", pair["id_token"], A),
        ("own_id", chat.tokens["id_token"], A),
        ("B_to_A", control.tokens["access_token"], A),
        ("A_to_B", chat.tokens["access_token"], B),
    ):
        r = d.http.tool(uri, raw, "a1")
        o[k] = r.status_code
        if r.status_code == 200:
            raise d.stop("inappropriate_token")
        require(
            r.status_code == 401 and b'"text"' not in r.content, "credential_denial"
        )
    o["read_delta"] = d.server.reads - before
    raw = chat.tokens["access_token"]
    verifier = d.server.verify
    pub = verifier.signing_key(raw)
    good = jwt.decode(raw, pub, algorithms=["RS256"], issuer=d.lab.issuer, audience=A)
    probe = d.note(
        "validator",
        method="in-process verifier, genuine credentials, separate expected inputs",
    )
    probe.update(
        own=d.read(chat),
        valid_purpose=access_purpose(good),
        wrong_issuer=denied(
            lambda: jwt.decode(
                raw, pub, algorithms=["RS256"], issuer=FOREIGN, audience=A
            )
        ),
        wrong_signature=denied(
            lambda: jwt.decode(
                raw, other_key, algorithms=["RS256"], issuer=d.lab.issuer, audience=A
            )
        ),
        wrong_algorithm=denied(
            lambda: jwt.decode(
                raw, pub, algorithms=["ES256"], issuer=d.lab.issuer, audience=A
            )
        ),
        unknown_key=denied(lambda: verifier.keys.select("unassigned-d0", "RS256")),
    )
    # Pure claim dictionaries, no signing or change to any issued token.
    examples = [
        {"aud": A, "typ": "ID"},
        {"aud": A, "typ": "Refresh"},
        {"aud": A, "typ": "Bearer", "token_use": "id"},
        {"aud": A, "typ": "Bearer", "at_hash": "marker"},
        {"aud": A},
        {"aud": A, "typ": "Bearer", "c_hash": "marker"},
    ]
    d.note(
        "purpose_model",
        constant_audience=True,
        checked=len(examples),
        rejected=sum(not access_purpose(i) for i in examples),
        allowed=access_purpose({"typ": "Bearer", "aud": A}),
    )
    ident = d.note("id_validation", real_id=True)
    idraw = chat.tokens["id_token"]

    def verify(**opts):
        defaults = dict(aud=chat.identity.client, nonce=chat.flow.nonce)
        return d.s.verify(idraw, **{**defaults, **opts})

    c = verify()
    ident.update(
        valid=c["sub"] == chat.identity.subject,
        wrong_nonce=denied(lambda: verify(nonce="independent-d0")),
        wrong_client=denied(lambda: verify(aud=d.lab.clients["codex"])),
        wrong_issuer=denied(lambda: verify(issuer=FOREIGN)),
        expiry_policy=denied(lambda: verify(clock=c["exp"])),
        wrong_signature=denied(
            lambda: jwt.decode(
                idraw,
                other_key,
                algorithms=["RS256"],
                issuer=d.lab.issuer,
                audience=chat.identity.client,
            )
        ),
    )
    original = verifier.keys
    actual = d.lab.call("GET", d.s.md["jwks_uri"]).json()["keys"]
    ev = d.note(
        "cache_model",
        mode="actual RS, controllable JWKS dependency and monotonic cache clock",
        ttl_s=30,
    )
    t = 0
    mode = actual

    def load():
        if mode is None:
            raise OSError("fixture unavailability")
        return mode

    try:
        verifier.keys = Cache(load, ttl=30, clock=lambda: t)
        ev["live"] = d.read(chat)
        mode = None
        t = 29
        ev["warm_outage"] = d.read(chat)
        t = 30
        ev["expired_outage"] = d.read(chat)
        mode = external
        t = 31
        ev["other_key_set"] = d.read(chat)
        mode = actual
        t = 62
        ev["restored"] = d.read(chat)
    finally:
        verifier.keys = original


def client_checks(d, web):
    o = d.note(
        "callback_policy", mode="offline local callback decisions, no AS submission"
    )

    def accepts(**changes):
        f = Flow(d.s, "web", extra={"resource": resource("web")})
        fields = {"state": f.state, "iss": d.lab.issuer, "code": "placeholder"}
        if changes.pop("repeated", False):
            f.callback = fields.copy()
        binding = changes.pop("bound", True)
        return f.accept(
            {k: v for k, v in {**fields, **changes}.items() if v is not None},
            "__Host-tx=" + f.binding if binding else "",
        )

    o.update(
        positive=accepts(),
        missing_state=not accepts(state=None),
        other_state=not accepts(state="distinct"),
        other_issuer=not accepts(iss=FOREIGN),
        missing_issuer=not accepts(iss=None),
        absent_cookie=not accepts(bound=False),
        ambiguous=not accepts(error="access_denied"),
        repeat_callback=not accepts(repeated=True),
    )
    require(
        all(
            o[key] is True
            for key in (
                "positive",
                "missing_state",
                "other_state",
                "other_issuer",
                "missing_issuer",
                "absent_cookie",
                "ambiguous",
                "repeat_callback",
            )
        ),
        "callback_binding",
    )
    o = d.note("browser_policy")
    page = web.context.new_page()
    r = page.goto(lab.WEB.rsplit("/", 1)[0] + "/self")
    o.update(
        authorized=r.status == 200,
        protected_cookie=d.rec["web"]["protected_cookie"],
        clean_storage=page.evaluate(
            "localStorage.length===0 && sessionStorage.length===0"
        ),
        clean_location=not urlsplit(page.url).query,
        cache_forbidden="no-store" in r.headers.get("cache-control", ""),
        no_referrer=r.headers.get("referrer-policy") == "no-referrer",
    )
    fresh = d.context().new_page()
    o["no_app_cookie"] = fresh.goto(lab.WEB.rsplit("/", 1)[0] + "/self").status
    o["sensitive_values_in_url"] = any(
        any(
            str(value) in p.url
            for value in (
                web.tokens["access_token"],
                web.tokens["refresh_token"],
                d.lab.secrets["web"],
            )
        )
        for p in web.context.pages
    )
    # The URI has a harmless placeholder only. Never place a credential in a URL.
    o["query_only"] = d.http.http.post(
        A + "?access_token=placeholder", timeout=5, allow_redirects=False
    ).status_code


def exchange_checks(d):
    """Bounded protocol conformance for fresh codes on the lab's static D0 clients."""
    c = d.open("transactions", "codex", "u2")

    def consent(name):
        f = Flow(d.s, name, scope="openid " + READ, extra={"resource": resource(name)})
        p = c.context.new_page()
        try:
            p.goto(d.s.endpoint(f))
            if not f.callback:
                button = p.locator(
                    'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
                )
                if button.count():
                    button.first.click()
            p.wait_for_url("**/done")
            require(
                f.callback.get("iss") == d.lab.issuer and "code" in f.callback,
                "transaction",
            )
            return f
        finally:
            p.close()

    def one(label, name, **opts):
        f = consent(name)
        o = d.note(label)
        if label == "bff_without_auth":
            r = d.lab.call(
                "POST",
                d.s.md["token_endpoint"],
                data=dict(
                    grant_type="authorization_code",
                    code=f.callback["code"],
                    code_verifier=f.secret,
                    client_id=d.lab.clients[name],
                    resource=resource(name),
                    redirect_uri=f.redirect,
                ),
            )
        elif label == "other_client_binding":
            r = d.s.token(
                "chat",
                grant_type="authorization_code",
                code=f.callback["code"],
                code_verifier=f.secret,
                resource=A,
                redirect_uri=f.redirect,
            )
        else:
            r = f.exchange(resource=resource(name), **opts)
        data = token_json(r)
        o.update(
            as_result=status(r),
            issued=bool(data.get("access_token") or data.get("refresh_token")),
        )
        if label == "draft_compatibility":
            o["compatibility_only"] = True
        elif o["issued"]:
            raise d.stop("binding_contradiction_" + label)

    one("bff_without_auth", "web")
    one("bff_without_verifier", "web", code_verifier=None)
    one("public_without_verifier", "codex", code_verifier=None)
    one("other_transaction", "codex", code_verifier=c.flow.secret)
    one("other_client_binding", "codex")
    one("different_redirect", "codex", redirect_uri=DUMMY_CB)
    one("draft_compatibility", "codex", legacy=False)
    f = consent("codex")
    o = d.note("one_time")

    def submit(i):
        start = time.monotonic()
        r = f.exchange(resource=A)
        return start, time.monotonic(), r

    with ThreadPoolExecutor(max_workers=2) as pool:
        pair = list(pool.map(submit, range(2)))
    o["overlap_ms"] = round(
        1000 * (min(v[1] for v in pair) - max(v[0] for v in pair)), 2
    )
    o["results"] = [status(r) for _, _, r in pair]
    o["issued"] = sum(bool(token_json(r).get("access_token")) for _, _, r in pair)
    if o["issued"] > 1:
        raise d.stop("one_time_code")
    r = f.exchange(resource=A)
    o["after_success"] = status(r)
    if token_json(r).get("access_token"):
        raise d.stop("code_reissued")


def rejection_checks(d):
    # No redirects followed. Every candidate origin is reserved to the D0 fixture.
    for label, name, extra, uri in [
        ("chat_path", "chat", {}, d.lab.redirect["chat"] + "/other"),
        ("chat_query", "chat", {}, d.lab.redirect["chat"] + "?item=1"),
        ("chat_host", "chat", {}, "https://b.iam.test/cb"),
        ("native_host", "codex", {}, "http://client.iam.test:8765/cb"),
        ("native_path", "codex", {}, DUMMY_CB + "/other"),
        (
            "no_challenge",
            "codex",
            {"code_challenge": None, "code_challenge_method": None},
            None,
        ),
        ("plain", "codex", {"code_challenge_method": "plain"}, None),
        ("implicit", "chat", {"response_type": "token"}, None),
    ]:
        f = Flow(
            d.s,
            name,
            scope="openid " + READ,
            extra={"resource": A, **extra},
            redirect=uri,
        )
        r = d.lab.call("GET", f.url)
        location = r.headers.get("Location", "")
        target = urlsplit(location)
        is_callback = bool(location and location.startswith(f.redirect))
        is_error = bool(
            is_callback
            and "error=" in target.query + target.fragment
            and "code=" not in target.query + target.fragment
        )
        o = d.note(
            "authorization_" + label,
            http=r.status_code,
            redirected_to_supplied=is_callback,
            callback_error=is_error,
            error_with_issuer=is_error and "iss=" in target.query + target.fragment,
            direct_rejection=400 <= r.status_code < 500 and not location,
            login_screen="kc-login" in r.text,
        )
        if uri and is_callback:
            raise d.stop("redirect_outside_registration")
        o["rejected"] = o["direct_rejection"] or (is_error and not uri)
    for grant in ["client_credentials", "password"]:
        # Disabled-flow check only, no password, user credential, or guessed secret.
        r = d.s.token("codex", grant_type=grant)
        d.note(
            "disabled_" + grant,
            result=status(r),
            issued=bool(token_json(r).get("access_token")),
        )
        if token_json(r).get("access_token"):
            raise d.stop("disabled_flow")


class ReadScopeHandler(ReadHandler):
    """Advertise the only obtainable scope to verified but narrowed callers."""

    def do_POST(self):
        target = self.origin()
        raw = self.headers.get("Authorization", "")
        if target in (A, B) and self.path == "/mcp" and raw.startswith("Bearer "):
            try:
                person = self.server.verify.identity(raw[7:], target)
            except Exception:
                return self.reply(401, auth=challenge(target, "invalid_token"))
            if not person.read:
                return self.reply(403, auth=challenge(target, "insufficient_scope"))
        return super().do_POST()


def scope_and_service(d, web):
    c = d.open("read_scope_control", "codex", "u2")
    o = d.note("reduced", initial=d.read(c))
    r = d.s.token(
        c.name,
        grant_type="refresh_token",
        refresh_token=c.tokens.pop("refresh_token"),
        resource=A,
        scope="openid",
    )
    o["renewed"] = status(r)
    raw = token_json(r)["access_token"]
    ident = d.server.verify.identity(raw, A)
    o["same_actor"] = (
        ident.subject == c.identity.subject and ident.client == c.identity.client
    )
    o["without_read"] = not ident.read
    before = d.server.reads
    denied_request = d.http.tool(A, raw, "a2")
    auth = denied_request.headers.get("WWW-Authenticate", "")
    o.update(
        response=denied_request.status_code,
        challenge='error="insufficient_scope"' in auth,
        only_read='scope="' + READ + '"' in auth,
        no_result=b'"result"' not in denied_request.content,
        read_delta=d.server.reads - before,
    )
    if o["response"] == 200 or o["read_delta"]:
        raise d.stop("withdrawn_scope_returned")

    # Existing D0 operator only. No new role, scope or business permission.
    o = d.note("operator_boundary")
    r = d.lab.call(
        "POST",
        d.s.md["token_endpoint"],
        data=dict(
            client_id="lab-admin",
            client_secret=d.lab.secrets["admin"],
            grant_type="client_credentials",
        ),
    )
    o["issued"] = status(r)
    require(r.status_code == 200, "operator")
    raw = token_json(r)["access_token"]
    ok = d.lab.call(
        "GET",
        lab.AS + "/admin/realms/lab/users/count",
        headers={"Authorization": "Bearer " + raw},
    )
    o["scoped_read"] = ok.status_code
    claims = jwt.decode(
        raw,
        d.server.verify.signing_key(raw),
        algorithms=["RS256"],
        issuer=d.lab.issuer,
        audience=lab.AS + "/admin/realms/lab",
        options={"require": ["sub", "exp", "iat", "azp"]},
    )
    o["separate"] = (
        claims["azp"] == "lab-admin"
        and claims["sub"] not in d.s.local_users.values()
        and claims["sub"] != web.identity.subject
    )
    before = d.server.reads
    o["business_denied"] = d.http.tool(A, raw, "a1").status_code
    o["read_delta"] = d.server.reads - before
    if o["business_denied"] == 200 or o["read_delta"]:
        raise d.stop("machine_privilege")


def log_review(d, *clients):
    # Authorized containers of this run only. Compare in memory, emit no content.
    owned = d.lab.list_owned("container")
    require(d.lab.run_id.startswith("iamv1kc-short-") and len(owned) == 4, "own_logs")
    samples = [d.lab.secrets["web"], d.lab.secrets["admin"]]
    for c in clients:
        samples.extend(
            c.tokens[k]
            for k in ("access_token", "refresh_token", "id_token")
            if c.tokens.get(k)
        )
        samples.extend([c.flow.secret, c.flow.callback["code"]])
    terms = [s.encode("utf8") for s in samples if len(s) >= 12]
    o = d.note(
        "log_review",
        mode="exact in-memory samples against bounded local stdout and stderr only",
        sample_count=len(terms),
        containers=0,
        matching_samples=0,
    )
    for cid in owned:
        result = subprocess.run(
            [*lab.BASE, "logs", cid], capture_output=True, timeout=24
        )
        require(result.returncode == 0, "own_log_read")
        o["containers"] += 1
        o["matching_samples"] += sum(
            term in result.stdout or term in result.stderr for term in terms
        )
        del result
    if o["matching_samples"]:
        raise d.stop("sensitive_log_sample")
