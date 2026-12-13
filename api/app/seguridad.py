"""Validación de los tokens de acceso emitidos por Keycloak.

La API no conoce contraseñas ni secretos compartidos: descarga la clave
pública del realm (JWKS) y verifica cada JWT con RS256, igual que haría
cualquier otro microservicio de la aplicación.
"""
import logging
import os
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

log = logging.getLogger("api.seguridad")

# Emisor público (el que ve el navegador) y URL interna para descargar las claves.
EMISOR = os.getenv("KEYCLOAK_EMISOR", "http://localhost:8180/realms/biblioteca")
JWKS_URL = os.getenv(
    "KEYCLOAK_JWKS_URL",
    "http://keycloak:8080/realms/biblioteca/protocol/openid-connect/certs",
)
AUDIENCIA = os.getenv("API_AUDIENCIA", "biblioteca-api")

_jwks = jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=300)
_bearer = HTTPBearer(auto_error=False)


@dataclass
class Usuario:
    id: str
    usuario: str
    nombre: str
    correo: str
    roles: set[str]


def _no_autenticado(detalle: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detalle,
        headers={"WWW-Authenticate": "Bearer"},
    )


def usuario_actual(
    credenciales: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Usuario:
    """Dependencia: exige un token Bearer válido y devuelve el usuario."""
    if credenciales is None:
        raise _no_autenticado("Falta el token de acceso (cabecera Authorization: Bearer)")
    token = credenciales.credentials
    try:
        clave = _jwks.get_signing_key_from_jwt(token).key
        datos = jwt.decode(
            token,
            clave,
            algorithms=["RS256"],
            audience=AUDIENCIA,
            issuer=EMISOR,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise _no_autenticado("El token de acceso expiró")
    except jwt.InvalidTokenError as e:
        log.warning("Token rechazado: %s", e)
        raise _no_autenticado("Token inválido: firma, emisor o audiencia no válidos")
    except jwt.PyJWKClientError as e:
        log.error("No se pudo obtener la clave pública de Keycloak: %s", e)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Keycloak no disponible")

    return Usuario(
        id=datos["sub"],
        usuario=datos.get("preferred_username", ""),
        nombre=datos.get("name", ""),
        correo=datos.get("email", ""),
        roles=set(datos.get("realm_access", {}).get("roles", [])),
    )


def requiere_rol(*roles: str):
    """Dependencia: exige que el usuario tenga al menos uno de los roles."""

    def verificar(usuario: Usuario = Depends(usuario_actual)) -> Usuario:
        if not usuario.roles.intersection(roles):
            log.warning("Acceso denegado a %s (roles %s, requiere %s)",
                        usuario.usuario, sorted(usuario.roles), roles)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Se requiere uno de estos roles: {', '.join(roles)}",
            )
        return usuario

    return verificar
