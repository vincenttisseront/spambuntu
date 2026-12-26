"""Client OpenID Connect du nœud Boîtes (Keycloak, Authentik, AD FS) : utilisé par le service de connexion et par l'essai de la console.

Tout ce qui vient du fournisseur est vérifié ici : certificat, émetteur, signature (algorithmes asymétriques seulement), destinataire, dates, « nonce » ;
PKCE et « state » côté navigateur. Les réponses sont bornées et les redirections HTTP jamais suivies : le secret du client partirait ailleurs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode, urlsplit

SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")      # jamais « none » ni HMAC
MAX_BODY, TIMEOUT, LEEWAY = 1024 * 1024, 8, 60
METADATA_TTL, KEYS_RETRY = 3600, 60
DOWN_TTL = 15                       # injoignable : nouvel essai après ce délai, sinon chaque requête attendrait à son tour et occuperait tout le service
ENDPOINTS = ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "introspection_endpoint", "end_session_endpoint")


class OidcError(Exception):
    """Refus : le jeton ou la réponse ne convient pas (message destiné au journal)."""


class ProviderDown(OidcError):
    """Le fournisseur ne répond pas : ni oui, ni non."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Provider:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        context = ssl.create_default_context(cafile=SYSTEM_CA)
        if cfg["private_ca"]:
            context.load_verify_locations(cadata=cfg["private_ca"])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), _NoRedirect())
        self.lock = threading.RLock()
        self._metadata, self._read_at = None, 0.0
        self._keys, self._keys_at = {}, 0.0
        self._down_until = 0.0

    # ------------------------------------------------------------------ échanges

    def fetch(self, url: str, data: dict | None = None, headers: dict | None = None) -> tuple:
        """(code HTTP, objet JSON). ProviderDown si le fournisseur est injoignable ou en panne."""
        if urlsplit(url).scheme != "https":
            raise OidcError(f"adresse refusée, HTTPS obligatoire : {url[:200]}")
        if time.monotonic() < self._down_until:
            raise ProviderDown(f"{urlsplit(url).netloc} : injoignable il y a un instant")
        body = urlencode(data).encode() if data is not None else None
        request = urllib.request.Request(url, data=body, headers={"Accept": "application/json", **(headers or {})})
        try:
            try:
                with self.opener.open(request, timeout=TIMEOUT) as answer:
                    status, text = answer.status, answer.read(MAX_BODY + 1)
            except urllib.error.HTTPError as exc:
                status, text = exc.code, exc.read(MAX_BODY + 1)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            self._down_until = time.monotonic() + DOWN_TTL
            detail = "certificat refusé" if "CERTIFICATE_VERIFY_FAILED" in str(exc) else type(getattr(exc, "reason", exc)).__name__
            raise ProviderDown(f"{urlsplit(url).netloc} : {detail}") from None
        if status >= 500 or len(text) > MAX_BODY:
            raise ProviderDown(f"{urlsplit(url).netloc} : réponse {status}")
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        return status, parsed if isinstance(parsed, dict) else {}

    def metadata(self) -> dict:
        with self.lock:
            if self._metadata and time.monotonic() - self._read_at < METADATA_TTL:
                return self._metadata
            url = self.cfg["issuer"].rstrip("/") + "/.well-known/openid-configuration"
            try:
                status, data = self.fetch(url)
            except ProviderDown:
                if self._metadata:                  # panne passagère : la description change rarement
                    return self._metadata
                raise
            if status != 200:
                raise OidcError(f"description du fournisseur introuvable ({url}, réponse {status})")
            issuer = data.get("issuer")
            if not isinstance(issuer, str) or issuer.rstrip("/") != self.cfg["issuer"].rstrip("/"):
                raise OidcError(f"le fournisseur s'annonce sous un autre nom : {str(issuer)[:200]}")
            for name in ENDPOINTS:
                value = data.get(name)
                if value is not None and (not isinstance(value, str) or urlsplit(value).scheme != "https"):
                    raise OidcError(f"{name} : adresse HTTPS attendue")
            if not all(data.get(name) for name in ENDPOINTS[:3]):
                raise OidcError("description du fournisseur incomplète")
            self._metadata, self._read_at = data, time.monotonic()
            return data

    def _client(self, data: dict) -> tuple:
        """Authentification du client auprès du fournisseur : (champs, en-têtes)."""
        methods = self.metadata().get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        if "client_secret_basic" in methods:
            pair = f"{quote(self.cfg['client_id'], safe='')}:{quote(self.cfg['client_secret'], safe='')}"
            return data, {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}
        return {**data, "client_id": self.cfg["client_id"], "client_secret": self.cfg["client_secret"]}, {}

    # ------------------------------------------------------------------ jetons signés

    def key(self, kid: str | None, algorithm: str):
        """Clé publique de signature. Une clé inconnue fait relire la liste, une fois par minute au plus : sinon des jetons forgés la feraient relire sans fin."""
        import jwt
        with self.lock:
            now = time.monotonic()
            found = self._keys.get(kid)
            if (found is None and now - self._keys_at > KEYS_RETRY) or not self._keys:
                status, data = self.fetch(self.metadata()["jwks_uri"])
                keys = {}
                for item in data.get("keys", [])[:50] if status == 200 and isinstance(data.get("keys"), list) else []:
                    if not isinstance(item, dict) or item.get("use", "sig") != "sig" or item.get("kty") not in ("RSA", "EC", "OKP"):
                        continue
                    if isinstance(item.get("kid"), (str, type(None))):
                        keys[item.get("kid")] = item
                self._keys, self._keys_at = keys, now
                found = keys.get(kid)
        # L'algorithme de la clé, s'il est annoncé ; sinon celui du jeton, que PyJWK refuse si le type de clé ne convient pas. Rien n'en est retenu : le
        # premier jeton venu, même forgé, fixerait celui des suivants.
        if found is None or found.get("alg", algorithm) != algorithm:
            raise OidcError("clé de signature inconnue")
        try:
            return jwt.PyJWK(found, algorithm=algorithm).key
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise OidcError("clé de signature inutilisable") from None

    def claims(self, token: str, audience: str | None) -> dict:
        """Contenu d'un jeton signé par le fournisseur, dates et émetteur vérifiés ; `audience` None : l'appelant vérifie le destinataire."""
        import jwt
        if not isinstance(token, str) or len(token) > 16384:
            raise OidcError("jeton absent ou trop long")
        try:
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg")
            if algorithm not in ALGORITHMS:
                raise OidcError("algorithme de signature refusé")
            return jwt.decode(token, self.key(header.get("kid"), algorithm), algorithms=[algorithm], audience=audience, issuer=self.metadata()["issuer"], leeway=LEEWAY,
                              options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": audience is not None})
        except jwt.PyJWTError as exc:
            raise OidcError(f"jeton refusé ({type(exc).__name__})") from None

    # ------------------------------------------------------------------ connexion d'un navigateur

    def authorization_url(self, redirect_uri: str, state: str, nonce: str, verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        query = {"response_type": "code", "client_id": self.cfg["client_id"], "redirect_uri": redirect_uri, "scope": self.cfg["scopes"], "state": state,
                 "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
        endpoint = self.metadata()["authorization_endpoint"]
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(query)

    def redeem(self, code: str, verifier: str, redirect_uri: str, nonce: str) -> tuple:
        """Échange le code. ({identité}, {jetons à garder})."""
        data, headers = self._client({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier})
        status, tokens = self.fetch(self.metadata()["token_endpoint"], data, headers)
        if status != 200:
            raise OidcError(f"échange du code refusé ({status}, {str(tokens.get('error', ''))[:60]})")
        claims = self.claims(tokens.get("id_token"), self.cfg["client_id"])
        if claims.get("nonce") != nonce:
            raise OidcError("jeton destiné à une autre connexion (nonce)")
        audience = claims.get("aud")
        if isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != self.cfg["client_id"]:
            raise OidcError("jeton destiné à plusieurs applications")
        if self.cfg["claim"] not in claims and isinstance(tokens.get("access_token"), str) and self.metadata().get("userinfo_endpoint"):
            status, info = self.fetch(self.metadata()["userinfo_endpoint"], headers={"Authorization": f"Bearer {tokens['access_token']}"})
            if status == 200 and info.get("sub") == claims["sub"]:          # sinon : réponse d'une autre personne
                claims = {**info, **claims}
        refresh = tokens.get("refresh_token")
        return claims, {"refresh": refresh if isinstance(refresh, str) else "", "id_token": tokens["id_token"], "sub": claims["sub"]}

    def name(self, claims: dict) -> str:
        """Identité annoncée, à rapprocher d'un compte. Une adresse que la personne a pu saisir elle-même n'est pas une preuve."""
        value = claims.get(self.cfg["claim"])
        if not isinstance(value, str) or not value or len(value) > 254:
            raise OidcError(f"« {self.cfg['claim']} » absent du jeton")
        if self.cfg["claim"] == "email" and self.cfg["require_verified"] and claims.get("email_verified") not in (True, "true"):
            raise OidcError("adresse non vérifiée par le fournisseur (email_verified)")
        return value

    def refresh(self, upstream: dict) -> dict:
        """Demande au fournisseur si la personne est toujours autorisée. Nouveaux jetons à garder ; OidcError : elle ne l'est plus."""
        data, headers = self._client({"grant_type": "refresh_token", "refresh_token": upstream["refresh"]})
        status, tokens = self.fetch(self.metadata()["token_endpoint"], data, headers)
        if status in (401, 429) or tokens.get("error") == "invalid_client":         # notre propre réglage est en cause, pas la personne
            raise ProviderDown(f"renouvellement impossible ({status})")
        if status != 200:
            raise OidcError(f"renouvellement refusé ({status}, {str(tokens.get('error', ''))[:60]})")
        kept = dict(upstream)
        if isinstance(tokens.get("refresh_token"), str):
            kept["refresh"] = tokens["refresh_token"]
        if isinstance(tokens.get("id_token"), str):
            if self.claims(tokens["id_token"], self.cfg["client_id"])["sub"] != upstream["sub"]:
                raise OidcError("renouvellement pour une autre personne")
            kept["id_token"] = tokens["id_token"]
        return kept

    def logout_url(self, upstream: dict, back: str) -> str:
        endpoint = self.metadata().get("end_session_endpoint")
        if not endpoint:
            return ""
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode({"id_token_hint": upstream.get("id_token", ""), "client_id": self.cfg["client_id"], "post_logout_redirect_uri": back})

    # ------------------------------------------------------------------ jeton présenté par un logiciel de messagerie

    def bearer(self, token: str) -> str:
        """Identité d'un jeton d'accès (JWT) présenté en XOAUTH2 ou OAUTHBEARER. Il doit nous être destiné : un jeton obtenu pour une autre application du
        même fournisseur n'ouvre pas la messagerie. Un jeton d'identité n'est pas un jeton d'accès."""
        claims = self.claims(token, None)
        audience = claims.get("aud")
        if self.cfg["client_id"] not in (audience if isinstance(audience, list) else [audience]) and claims.get("azp") != self.cfg["client_id"]:
            raise OidcError("jeton destiné à une autre application")
        if claims.get("typ", "Bearer") != "Bearer" or "at_hash" in claims or "c_hash" in claims:
            raise OidcError("ce n'est pas un jeton d'accès")
        endpoint = self.metadata().get("introspection_endpoint")
        if endpoint:                                # compte désactivé ou session fermée depuis l'émission du jeton
            data, headers = self._client({"token": token, "token_type_hint": "access_token"})
            status, answer = self.fetch(endpoint, data, headers)
            if status != 200 or answer.get("active") is not True:
                raise OidcError("jeton révoqué")
        return self.name(claims)


def check(cfg: dict) -> dict:
    """Essai depuis la console : le fournisseur répond-il, sous le bon nom, avec des clés utilisables ?"""
    provider = Provider(cfg)
    data = provider.metadata()
    status, keys = provider.fetch(data["jwks_uri"])
    algorithms = sorted({str(k.get("alg", k.get("kty")))[:20] for k in keys.get("keys", []) if isinstance(k, dict) and k.get("use", "sig") == "sig" and k.get("kty") in ("RSA", "EC", "OKP")})
    if status != 200 or not algorithms:
        raise OidcError("aucune clé de signature publiée")
    # Un code faux distingue un secret refusé (invalid_client) d'un secret accepté (invalid_grant).
    fields, headers = provider._client({"grant_type": "authorization_code", "code": "essai", "redirect_uri": cfg["redirect_uri"], "code_verifier": "x" * 43})
    status, answer = provider.fetch(data["token_endpoint"], fields, headers)
    if status == 401 or answer.get("error") in ("invalid_client", "unauthorized_client"):
        raise OidcError("identifiant ou secret du client refusé par le fournisseur")
    scopes = data.get("scopes_supported") if isinstance(data.get("scopes_supported"), list) else []
    missing = [s for s in cfg["scopes"].split() if scopes and s not in scopes]
    return {"issuer": data["issuer"], "algorithms": algorithms, "missing_scopes": missing, "refresh": "refresh_token" in (data.get("grant_types_supported") or ["refresh_token"]),
            "introspection": bool(data.get("introspection_endpoint")), "logout": bool(data.get("end_session_endpoint"))}


def valid_issuer(value: str) -> bool:
    parts = urlsplit(value)
    return bool(parts.scheme == "https" and re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?", parts.netloc) and re.fullmatch(r"[A-Za-z0-9/._~%+-]*", parts.path)
                and not parts.query and not parts.fragment and len(value) <= 500)
