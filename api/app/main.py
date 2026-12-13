"""API de la biblioteca: protegida con tokens JWT emitidos por Keycloak.

Roles:
  - estudiante:    ver catálogo, solicitar préstamos y ver los suyos
  - bibliotecario: registrar libros, ver todos los préstamos y registrar devoluciones
  - admin:         panel de administración (resumen general)
Los datos se guardan en memoria: se reinician al reiniciar el contenedor.
"""
import logging
from datetime import date, timedelta
from itertools import count
from threading import Lock

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .seguridad import Usuario, requiere_rol, usuario_actual

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("api")

app = FastAPI(
    title="API Biblioteca",
    description="Catálogo y préstamos. Requiere un token de acceso de Keycloak (Bearer).",
    version="1.0.0",
)

_lock = Lock()
_ids_libro = count(7)
_ids_prestamo = count(1)
DIAS_PRESTAMO = 14

LIBROS: dict[int, dict] = {
    1: {"id": 1, "titulo": "Sistemas distribuidos: principios y paradigmas", "autor": "Andrew S. Tanenbaum", "anio": 2008, "ejemplares": 3, "disponibles": 3},
    2: {"id": 2, "titulo": "Designing Data-Intensive Applications", "autor": "Martin Kleppmann", "anio": 2017, "ejemplares": 2, "disponibles": 2},
    3: {"id": 3, "titulo": "Clean Architecture", "autor": "Robert C. Martin", "anio": 2017, "ejemplares": 2, "disponibles": 2},
    4: {"id": 4, "titulo": "OAuth 2 in Action", "autor": "Justin Richer y Antonio Sanso", "anio": 2017, "ejemplares": 1, "disponibles": 1},
    5: {"id": 5, "titulo": "Building Microservices", "autor": "Sam Newman", "anio": 2021, "ejemplares": 2, "disponibles": 2},
    6: {"id": 6, "titulo": "Docker Deep Dive", "autor": "Nigel Poulton", "anio": 2023, "ejemplares": 1, "disponibles": 1},
}
PRESTAMOS: dict[int, dict] = {}


class LibroNuevo(BaseModel):
    titulo: str = Field(min_length=2, max_length=150)
    autor: str = Field(min_length=2, max_length=100)
    anio: int = Field(ge=1450, le=2100)
    ejemplares: int = Field(ge=1, le=50)


class SolicitudPrestamo(BaseModel):
    libro_id: int


@app.get("/salud", tags=["público"])
def salud():
    return {"estado": "ok"}


@app.get("/yo", tags=["cualquier usuario autenticado"])
def quien_soy(usuario: Usuario = Depends(usuario_actual)):
    return {"usuario": usuario.usuario, "nombre": usuario.nombre,
            "correo": usuario.correo, "roles": sorted(usuario.roles)}


@app.get("/libros", tags=["cualquier usuario autenticado"])
def listar_libros(usuario: Usuario = Depends(usuario_actual)):
    log.info("Catálogo consultado por %s", usuario.usuario)
    return list(LIBROS.values())


@app.post("/libros", status_code=201, tags=["bibliotecario"])
def registrar_libro(datos: LibroNuevo, usuario: Usuario = Depends(requiere_rol("bibliotecario"))):
    with _lock:
        libro_id = next(_ids_libro)
        libro = {"id": libro_id, **datos.model_dump(), "disponibles": datos.ejemplares}
        LIBROS[libro_id] = libro
    log.info("Libro %s registrado por %s", libro_id, usuario.usuario)
    return libro


@app.post("/prestamos", status_code=201, tags=["estudiante"])
def solicitar_prestamo(datos: SolicitudPrestamo, usuario: Usuario = Depends(requiere_rol("estudiante"))):
    with _lock:
        libro = LIBROS.get(datos.libro_id)
        if libro is None:
            raise HTTPException(404, "El libro no existe")
        if libro["disponibles"] < 1:
            raise HTTPException(409, "No hay ejemplares disponibles")
        activos = [p for p in PRESTAMOS.values()
                   if p["usuario"] == usuario.usuario and p["estado"] == "activo"]
        if any(p["libro_id"] == libro["id"] for p in activos):
            raise HTTPException(409, "Ya tienes este libro prestado")
        if len(activos) >= 3:
            raise HTTPException(409, "Máximo 3 préstamos activos por estudiante")
        libro["disponibles"] -= 1
        prestamo = {
            "id": next(_ids_prestamo), "libro_id": libro["id"], "titulo": libro["titulo"],
            "usuario": usuario.usuario, "nombre": usuario.nombre,
            "fecha": date.today().isoformat(),
            "vence": (date.today() + timedelta(days=DIAS_PRESTAMO)).isoformat(),
            "estado": "activo",
        }
        PRESTAMOS[prestamo["id"]] = prestamo
    log.info("Préstamo %s: %s pidió el libro %s", prestamo["id"], usuario.usuario, libro["id"])
    return prestamo


@app.get("/prestamos/mios", tags=["estudiante"])
def mis_prestamos(usuario: Usuario = Depends(requiere_rol("estudiante"))):
    return [p for p in PRESTAMOS.values() if p["usuario"] == usuario.usuario]


@app.get("/prestamos", tags=["bibliotecario"])
def todos_los_prestamos(usuario: Usuario = Depends(requiere_rol("bibliotecario"))):
    return list(PRESTAMOS.values())


@app.post("/prestamos/{prestamo_id}/devolucion", tags=["bibliotecario"])
def registrar_devolucion(prestamo_id: int, usuario: Usuario = Depends(requiere_rol("bibliotecario"))):
    with _lock:
        prestamo = PRESTAMOS.get(prestamo_id)
        if prestamo is None:
            raise HTTPException(404, "El préstamo no existe")
        if prestamo["estado"] != "activo":
            raise HTTPException(409, "El préstamo ya fue devuelto")
        prestamo["estado"] = "devuelto"
        prestamo["devuelto_el"] = date.today().isoformat()
        LIBROS[prestamo["libro_id"]]["disponibles"] += 1
    log.info("Devolución del préstamo %s registrada por %s", prestamo_id, usuario.usuario)
    return prestamo


@app.get("/admin/resumen", tags=["admin"])
def resumen_admin(usuario: Usuario = Depends(requiere_rol("admin"))):
    activos = [p for p in PRESTAMOS.values() if p["estado"] == "activo"]
    return {
        "libros": len(LIBROS),
        "ejemplares": sum(l["ejemplares"] for l in LIBROS.values()),
        "disponibles": sum(l["disponibles"] for l in LIBROS.values()),
        "prestamos_totales": len(PRESTAMOS),
        "prestamos_activos": len(activos),
        "lectores_con_prestamos": len({p["usuario"] for p in activos}),
    }
