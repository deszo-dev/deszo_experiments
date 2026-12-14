"""Stricter issuer profiles for the IAM-02R resource. Never use fields from an unverified JWT."""

import jwt
from transport import A, B, READ, Validator, scope_set

ACCESS_TYPES = {"at+jwt", "application/at+jwt"}


def token_kind(header, claims, arm):
    """Independent of target, subject, client and scopes. Input must already be authenticated."""
    label = header.get("typ")
    if not isinstance(label, str):
        return "reject"
    typ = label.lower()
    if claims.get("token_use") not in (None, "access") or any(
        k in claims for k in ("at_hash", "c_hash")
    ):
        return "reject"
    if arm in ("A1", "A6"):
        if typ in ({"jwt"} | ACCESS_TYPES) and claims.get("typ") == "Bearer":
            return "signed_bearer"
    if arm == "A5" and typ in ACCESS_TYPES and claims.get("typ") in (None, "Bearer"):
        return "access_media_type"
    return "reject"


def client_bound(claims, clients):
    names = [claims[k] for k in ("client_id", "azp") if k in claims]
    return bool(
        names
        and all(isinstance(v, str) and v == names[0] and v in clients for v in names)
    )


def audience(c, client, uri):
    actual = c.get("aud")
    values = actual if isinstance(actual, list) else [actual]
    if not values or not all(isinstance(item, str) and item for item in values):
        raise jwt.InvalidAudienceError("invalid shape")
    other = B if uri == A else A
    return dict(
        entries=len(values),
        target=uri in values,
        contains_client=client in values,
        other_api=other in values,
        only_target=values == [uri],
        exact_target_and_client=len(values) == 2 and set(values) == {uri, client},
        unexpected=bool(set(values) - {client, uri}),
    )


class PurposeValidator(Validator):
    """The pinned issuer still needs its own JWKS, exact target, and a bound client."""

    def __init__(self, base, arm, clients):
        super().__init__(base.issuer, base.keys)
        self.arm = arm
        self.clients = clients

    def check(self, raw, uri):
        c = super().check(raw, uri)
        return self.authenticated(jwt.get_unverified_header(raw), c, uri)

    def authenticated(self, header, c, uri):
        """Post-signature policy shared with the offline matched-claims control."""
        if c.get("iss") != self.issuer or uri not in (A, B):
            raise jwt.InvalidTokenError("binding")
        if token_kind(header, c, self.arm) == "reject":
            raise jwt.InvalidTokenError("not access")
        if not client_bound(c, self.clients):
            raise jwt.InvalidTokenError("client")
        info = audience(c, c.get("azp", c.get("client_id")), uri)
        if (
            not info["target"]
            or info["unexpected"]
            or (
                not info["only_target"]
                and not (self.arm == "A6" and info["exact_target_and_client"])
            )
        ):
            raise jwt.InvalidAudienceError("audience")
        if READ not in scope_set(c):
            raise jwt.InvalidTokenError("required read")
        return c


def provider_evidence(g, arm):
    # Each authentic token was separately verified with its own intended audience.
    # Determine purpose first in this diagnostic, without consuming aud, scopes or sub.
    def classify(raw, claims):
        h = jwt.get_unverified_header(raw)
        signals = {
            k: claims[k]
            for k in ("typ", "token_use", "at_hash", "c_hash")
            if k in claims
        }
        code = token_kind(h, signals, arm)
        return dict(
            rule=code,
            typed_access=str(h.get("typ")).lower() in ACCESS_TYPES,
            signed_bearer=claims.get("typ") == "Bearer",
            signed_id=claims.get("typ") in ("ID", "Id", "id"),
            has_nonce="nonce" in claims,
        )

    return dict(
        access=classify(g["at"], g["claims"]),
        identity=classify(g["tokens"]["id_token"], g["identity"]),
    )
