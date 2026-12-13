"""Aplicación web de la biblioteca: inicio y cierre de sesión con Keycloak.

La web nunca ve la contraseña del usuario: delega el inicio de sesión en
Keycloak (OpenID Connect) y usa el token de acceso para llamar a la API.
Los tokens se guardan en memoria del servidor; el navegador solo recibe una
cookie firmada con el identificador de la sesión.
"""
import json
import logging
import os
import secrets
import time
from pathlib import Path

import httpx
import jwt
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import oidc

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("web")

API_URL = os.getenv("API_URL", "http://api:8001")
BASE = Path(__file__).parent

app = FastAPI(title="Biblioteca - Web", docs_url=None, redoc_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", secrets.token_urlsafe(32)),
    session_cookie="biblioteca_sesion",
    same_site="lax",
    https_only=False,  # en producción: True (solo HTTPS)
)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
plantillas = Jinja2Templates(directory=BASE / "templates")

# sid -> {"tokens": {...}, "usuario": {...}}
SESIONES: dict[str, dict] = {}

ROLES_SECCION = {
    "prestamos": {"estudiante"},
    "gestion": {"bibliotecario"},
    "admin": {"admin"},
}


class NoAutenticado(Exception):
    pass


class SinPermiso(Exception):
    def __init__(self, requeridos: set[str]):
        self.requeridos = requeridos


def _sesion(request: Request) -> dict | None:
    sid = request.session.get("sid")
    return SESIONES.get(sid) if sid else None


def render(request: Request, plantilla: str, **contexto):
    sesion = _sesion(request)
    contexto.setdefault("usuario", sesion["usuario"] if sesion else None)
    contexto["mensaje"] = request.session.pop("mensaje", None)
    return plantillas.TemplateResponse(request, plantilla, contexto,
                                       status_code=contexto.pop("status_code", 200))


async def sesion_activa(request: Request, *roles: str) -> dict:
    """Exige sesión iniciada (y, si se indican, alguno de los roles)."""
    sesion = _sesion(request)
    if not sesion:
        raise NoAutenticado()
    tokens = await oidc.refrescar(sesion["tokens"])
    if tokens is None:  # la sesión de Keycloak expiró o fue cerrada
        SESIONES.pop(request.session.pop("sid", None), None)
        raise NoAutenticado()
    sesion["tokens"] = tokens
    if roles and not set(sesion["usuario"]["roles"]).intersection(roles):
        raise SinPermiso(set(roles))
    return sesion


async def llamar_api(sesion: dict, metodo: str, ruta: str, **kwargs) -> httpx.Response:
    cabeceras = {"Authorization": f"Bearer {sesion['tokens']['access_token']}"}
    async with httpx.AsyncClient(base_url=API_URL, timeout=10) as cliente:
        return await cliente.request(metodo, ruta, headers=cabeceras, **kwargs)


def _detalle(r: httpx.Response) -> str:
    try:
        return r.json().get("detail", r.text)
    except ValueError:
        return r.text


@app.exception_handler(NoAutenticado)
async def _manejar_no_autenticado(request: Request, exc: NoAutenticado):
    request.session["despues_login"] = str(request.url.path)
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(SinPermiso)
async def _manejar_sin_permiso(request: Request, exc: SinPermiso):
    sesion = _sesion(request)
    log.warning("Acceso denegado a %s para %s", request.url.path,
                sesion["usuario"]["usuario"] if sesion else "?")
    return render(request, "error.html", status_code=403, codigo=403,
                  titulo="Acceso denegado",
                  detalle=f"Esta sección requiere el rol: {', '.join(sorted(exc.requeridos))}.")


# ------------------------------------------------------------------ sesión
@app.get("/", response_class=HTMLResponse)
async def inicio(request: Request, sesion: str | None = None):
    if sesion == "cerrada":
        request.session["mensaje"] = "Cerraste sesión correctamente en la aplicación y en Keycloak."
        return RedirectResponse("/", status_code=303)
    return render(request, "inicio.html")


@app.get("/login")
async def login(request: Request):
    url, estado = oidc.iniciar_login()
    request.session["oidc"] = estado
    return RedirectResponse(url, status_code=303)


@app.get("/callback")
async def callback(request: Request, code: str | None = None, state: str | None = None,
                   error: str | None = None):
    estado = request.session.pop("oidc", None)
    if error or not code or not estado or state != estado["state"]:
        log.warning("Callback inválido (error=%s)", error)
        return render(request, "error.html", status_code=400, codigo=400,
                      titulo="No se pudo iniciar sesión",
                      detalle="La respuesta de Keycloak no es válida o el estado no coincide. "
                              "Vuelve a intentarlo.")
    try:
        tokens, id_claims = await oidc.canjear_codigo(code, estado["verifier"], estado["nonce"])
        access_claims = oidc.validar_jwt(tokens["access_token"], oidc.AUDIENCIA_API)
    except (oidc.ErrorOIDC, jwt.InvalidTokenError) as e:
        log.error("Error validando tokens: %s", e)
        return render(request, "error.html", status_code=401, codigo=401,
                      titulo="Token no válido", detalle=str(e))

    sid = secrets.token_urlsafe(32)
    SESIONES[sid] = {"tokens": tokens, "usuario": oidc.info_usuario(access_claims),
                     "inicio": time.time()}
    request.session["sid"] = sid
    usuario = SESIONES[sid]["usuario"]
    log.info("Sesión iniciada: %s con roles %s", usuario["usuario"], usuario["roles"])
    request.session["mensaje"] = f"Bienvenido/a, {usuario['nombre']}."
    return RedirectResponse(request.session.pop("despues_login", "/"), status_code=303)


@app.get("/logout")
async def logout(request: Request):
    sesion = SESIONES.pop(request.session.get("sid", ""), None)
    request.session.clear()
    if sesion:
        log.info("Sesión cerrada: %s", sesion["usuario"]["usuario"])
    return RedirectResponse(oidc.url_logout(sesion["tokens"].get("id_token") if sesion else None),
                            status_code=303)


@app.get("/mi-sesion", response_class=HTMLResponse)
async def mi_sesion(request: Request):
    sesion = await sesion_activa(request)
    token = sesion["tokens"]["access_token"]
    cabecera = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})  # ya se validó al iniciar sesión
    visibles = {k: claims[k] for k in ("iss", "aud", "sub", "azp", "preferred_username", "name",
                                       "email", "realm_access", "scope", "iat", "exp") if k in claims}
    return render(request, "sesion.html", token=token,
                  cabecera=json.dumps(cabecera, indent=2),
                  claims=json.dumps(visibles, indent=2, ensure_ascii=False),
                  expira_en=int(sesion["tokens"]["expira"] - time.time()))


# ------------------------------------------------------------------ catálogo
@app.get("/catalogo", response_class=HTMLResponse)
async def catalogo(request: Request):
    sesion = await sesion_activa(request)
    r = await llamar_api(sesion, "GET", "/libros")
    return render(request, "catalogo.html", libros=r.json() if r.is_success else [])


@app.post("/catalogo/libros")
async def registrar_libro(request: Request, titulo: str = Form(...), autor: str = Form(...),
                          anio: int = Form(...), ejemplares: int = Form(...)):
    sesion = await sesion_activa(request, "bibliotecario")
    r = await llamar_api(sesion, "POST", "/libros", json={
        "titulo": titulo, "autor": autor, "anio": anio, "ejemplares": ejemplares})
    request.session["mensaje"] = (f"Libro «{titulo}» registrado." if r.is_success
                                  else f"No se pudo registrar: {_detalle(r)}")
    return RedirectResponse("/catalogo", status_code=303)


# ------------------------------------------------------------------ estudiante
@app.get("/prestamos", response_class=HTMLResponse)
async def mis_prestamos(request: Request):
    sesion = await sesion_activa(request, *ROLES_SECCION["prestamos"])
    r = await llamar_api(sesion, "GET", "/prestamos/mios")
    return render(request, "prestamos.html", prestamos=r.json() if r.is_success else [])


@app.post("/prestamos")
async def solicitar_prestamo(request: Request, libro_id: int = Form(...)):
    sesion = await sesion_activa(request, *ROLES_SECCION["prestamos"])
    r = await llamar_api(sesion, "POST", "/prestamos", json={"libro_id": libro_id})
    request.session["mensaje"] = (f"Préstamo registrado: «{r.json()['titulo']}», vence el {r.json()['vence']}."
                                  if r.is_success else f"No se pudo prestar: {_detalle(r)}")
    return RedirectResponse("/prestamos" if r.is_success else "/catalogo", status_code=303)


# ------------------------------------------------------------------ bibliotecario
@app.get("/gestion", response_class=HTMLResponse)
async def gestion(request: Request):
    sesion = await sesion_activa(request, *ROLES_SECCION["gestion"])
    r = await llamar_api(sesion, "GET", "/prestamos")
    return render(request, "gestion.html", prestamos=r.json() if r.is_success else [])


@app.post("/gestion/{prestamo_id}/devolucion")
async def devolver(request: Request, prestamo_id: int):
    sesion = await sesion_activa(request, *ROLES_SECCION["gestion"])
    r = await llamar_api(sesion, "POST", f"/prestamos/{prestamo_id}/devolucion")
    request.session["mensaje"] = ("Devolución registrada." if r.is_success
                                  else f"No se pudo registrar: {_detalle(r)}")
    return RedirectResponse("/gestion", status_code=303)


# ------------------------------------------------------------------ admin
@app.get("/admin", response_class=HTMLResponse)
async def admin(request: Request):
    sesion = await sesion_activa(request, *ROLES_SECCION["admin"])
    r = await llamar_api(sesion, "GET", "/admin/resumen")
    activas = [{"usuario": s["usuario"]["usuario"], "roles": s["usuario"]["roles"],
                "desde": time.strftime("%H:%M:%S", time.localtime(s["inicio"]))}
               for s in SESIONES.values()]
    return render(request, "admin.html", resumen=r.json() if r.is_success else {},
                  sesiones=activas)


@app.get("/salud")
async def salud():
    return {"estado": "ok"}
