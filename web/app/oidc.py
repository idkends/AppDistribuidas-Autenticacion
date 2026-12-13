"""Cliente OpenID Connect para Keycloak (flujo de código de autorización + PKCE).

Se implementa a mano, sin bibliotecas de terceros, para que cada paso del
protocolo quede a la vista:
  1. /login     -> redirige al formulario de Keycloak con state, nonce y PKCE
  2. /callback  -> canjea el código por tokens y valida el token de identidad
  3. refrescar  -> renueva el token de acceso con el refresh token
  4. /logout    -> cierra la sesión local y la de Keycloak (RP-initiated logout)
"""
import base64
import hashlib
import os
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt

# El navegador habla con Keycloak por localhost; los contenedores, por la red interna.
URL_PUBLICA = os.getenv("KEYCLOAK_URL_PUBLICA", "http://localhost:8180")
URL_INTERNA = os.getenv("KEYCLOAK_URL_INTERNA", "http://keycloak:8080")
REALM = os.getenv("KEYCLOAK_REALM", "biblioteca")
CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "biblioteca-web")
CLIENT_SECRET = os.getenv("KEYCLOAK_CLIENT_SECRET", "biblioteca-web-secreto-dev")
APP_URL = os.getenv("APP_URL", "http://localhost:8000")
AUDIENCIA_API = os.getenv("API_AUDIENCIA", "biblioteca-api")

EMISOR = f"{URL_PUBLICA}/realms/{REALM}"
_OIDC_PUB = f"{EMISOR}/protocol/openid-connect"
_OIDC_INT = f"{URL_INTERNA}/realms/{REALM}/protocol/openid-connect"
REDIRECT_URI = f"{APP_URL}/callback"

_jwks = jwt.PyJWKClient(f"{_OIDC_INT}/certs", cache_keys=True, lifespan=300)


class ErrorOIDC(Exception):
    pass


def _b64url(datos: bytes) -> str:
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


def iniciar_login() -> tuple[str, dict]:
    """Devuelve la URL de Keycloak y los valores a guardar en la sesión."""
    estado = {
        "state": secrets.token_urlsafe(24),
        "nonce": secrets.token_urlsafe(24),
        "verifier": secrets.token_urlsafe(48),
    }
    challenge = _b64url(hashlib.sha256(estado["verifier"].encode()).digest())
    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": REDIRECT_URI,
        "state": estado["state"],
        "nonce": estado["nonce"],
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return f"{_OIDC_PUB}/auth?{urlencode(params)}", estado


def validar_jwt(token: str, audiencia: str) -> dict:
    clave = _jwks.get_signing_key_from_jwt(token).key
    return jwt.decode(token, clave, algorithms=["RS256"], audience=audiencia, issuer=EMISOR)


def _guardar_tokens(respuesta: dict) -> dict:
    ahora = time.time()
    return {
        "access_token": respuesta["access_token"],
        "refresh_token": respuesta.get("refresh_token"),
        "id_token": respuesta.get("id_token"),
        "expira": ahora + respuesta.get("expires_in", 300),
    }


async def canjear_codigo(codigo: str, verifier: str, nonce: str) -> tuple[dict, dict]:
    """Canjea el código de autorización por tokens y valida el token de identidad."""
    async with httpx.AsyncClient(timeout=10) as cliente:
        r = await cliente.post(f"{_OIDC_INT}/token", data={
            "grant_type": "authorization_code",
            "code": codigo,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        }, auth=(CLIENT_ID, CLIENT_SECRET))
    if r.status_code != 200:
        raise ErrorOIDC(f"Keycloak rechazó el código: {r.text}")
    tokens = _guardar_tokens(r.json())
    id_claims = validar_jwt(tokens["id_token"], CLIENT_ID)
    if id_claims.get("nonce") != nonce:
        raise ErrorOIDC("El nonce del token de identidad no coincide")
    return tokens, id_claims


async def refrescar(tokens: dict) -> dict | None:
    """Renueva el token de acceso si está por expirar. None si la sesión ya no es válida."""
    if tokens["expira"] - time.time() > 30:
        return tokens
    if not tokens.get("refresh_token"):
        return None
    async with httpx.AsyncClient(timeout=10) as cliente:
        r = await cliente.post(f"{_OIDC_INT}/token", data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
        }, auth=(CLIENT_ID, CLIENT_SECRET))
    if r.status_code != 200:
        return None
    nuevos = _guardar_tokens(r.json())
    nuevos["id_token"] = nuevos["id_token"] or tokens.get("id_token")
    return nuevos


def url_logout(id_token: str | None) -> str:
    params = {"client_id": CLIENT_ID,
              "post_logout_redirect_uri": f"{APP_URL}/?sesion=cerrada"}
    if id_token:
        params["id_token_hint"] = id_token
    return f"{_OIDC_PUB}/logout?{urlencode(params)}"


def info_usuario(access_claims: dict) -> dict:
    roles = access_claims.get("realm_access", {}).get("roles", [])
    return {
        "usuario": access_claims.get("preferred_username"),
        "nombre": access_claims.get("name") or access_claims.get("preferred_username"),
        "correo": access_claims.get("email"),
        "roles": sorted(r for r in roles if r in {"estudiante", "bibliotecario", "admin"}),
    }
