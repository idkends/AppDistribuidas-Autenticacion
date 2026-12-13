# Biblioteca Universitaria: autenticación con Keycloak

Práctica de **Aplicaciones Distribuidas** (NRC 36880): una aplicación de biblioteca con inicio y cierre de sesión, y permisos por rol, delegados a **Keycloak** mediante **OpenID Connect**.

- **Autor:** Kenned Sigcha
- **Docente:** Jordy Corrales

## Descripción del proyecto

La aplicación permite consultar el catálogo de una biblioteca, solicitar préstamos y gestionarlos. Cada usuario ve y puede hacer cosas distintas según su **rol**, definido en Keycloak:

| Rol | Qué puede hacer |
|---|---|
| `estudiante` | Ver el catálogo, solicitar préstamos (máximo 3 activos) y ver sus préstamos |
| `bibliotecario` | Ver el catálogo, registrar libros nuevos, ver todos los préstamos y registrar devoluciones |
| `admin` | Panel de administración con el resumen de la biblioteca y las sesiones activas. También tiene el rol `bibliotecario` |

La aplicación **nunca ve la contraseña del usuario**. El inicio de sesión ocurre en la página de Keycloak, que devuelve tokens JWT firmados. La web usa esos tokens para llamar a la API, y la API los valida por su cuenta con la clave pública de Keycloak.

### Arquitectura

```mermaid
flowchart LR
    U[Navegador] -- "1. /login" --> W[biblioteca-web<br/>FastAPI :8000]
    W -- "2. redirige al login" --> U
    U -- "3. usuario y contraseña" --> K[Keycloak<br/>:8180]
    K -- "4. código de autorización" --> W
    W -- "5. canjea el código por tokens<br/>(red interna)" --> K
    W -- "6. Authorization: Bearer JWT" --> A[biblioteca-api<br/>FastAPI :8001]
    A -- "7. descarga la clave pública (JWKS)<br/>y valida RS256, emisor, audiencia y rol" --> K
```

| Contenedor | Puerto | Función |
|---|---|---|
| `keycloak` | 8180 | Servidor de identidad. Al arrancar importa el realm `biblioteca` con sus roles, usuarios y el cliente de la web |
| `biblioteca-web` | 8000 | Interfaz web. Hace el inicio y cierre de sesión con OpenID Connect y muestra las páginas según el rol |
| `biblioteca-api` | 8001 | API REST del catálogo y los préstamos. Exige un token de acceso válido en cada petición y comprueba el rol |

### Cómo funciona la autenticación

- **Inicio de sesión:** flujo de código de autorización con PKCE (S256), `state` y `nonce`, implementado paso a paso en [web/app/oidc.py](web/app/oidc.py). Al volver de Keycloak, la web valida la firma del token de identidad, su emisor, su audiencia y el `nonce`.
- **Sesión:** los tokens se guardan en el servidor; el navegador solo recibe una cookie firmada con el identificador de la sesión. El token de acceso dura 5 minutos y la web lo renueva sola con el *refresh token*.
- **Cierre de sesión:** la web borra su sesión y redirige al endpoint de *logout* de Keycloak con `id_token_hint`. Así se cierra también la sesión de Keycloak (RP-initiated logout) y el siguiente inicio de sesión vuelve a pedir la contraseña.
- **Roles en la web:** cada página exige un rol. Si el usuario no lo tiene, recibe una página **403 Acceso denegado**, aunque escriba la URL a mano.
- **Roles en la API:** [api/app/seguridad.py](api/app/seguridad.py) valida cada JWT con RS256 usando las claves públicas del realm (`/protocol/openid-connect/certs`). Comprueba la firma, la expiración, el emisor y la audiencia `biblioteca-api`, y lee los roles de `realm_access.roles`. Responde **401** sin token o con un token inválido, y **403** si falta el rol.

### Tecnologías utilizadas

| Tecnología | Versión | Uso |
|---|---|---|
| Keycloak | 26.8.2 | Servidor de identidad (OpenID Connect, OAuth 2.0, JWT) |
| Python | 3.12 | Lenguaje de la web y de la API |
| FastAPI | 0.168.0 | Framework web y de la API |
| Uvicorn | 0.56.0 | Servidor ASGI |
| PyJWT (con `cryptography`) | 2.15.1 | Validación de los JWT con RS256 y JWKS |
| HTTPX | 0.29.0 | Llamadas de la web a Keycloak y a la API |
| Jinja2 | 3.1.6 | Plantillas HTML |
| Docker y Docker Compose | — | Ejecución reproducible de los tres contenedores |

## Requisitos previos

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (o Docker Engine con el plugin Compose v2).
- Puertos libres en el equipo: **8000**, **8001** y **8180**.
- Unos 2 GB de RAM libres para Keycloak.

## Instalación y ejecución con Docker

1. Clonar el repositorio:

   ```powershell
   git clone https://github.com/idkends/AppDistribuidas-Autenticacion.git
   cd AppDistribuidas-Autenticacion
   ```

2. Construir las imágenes y levantar los contenedores:

   ```powershell
   docker compose up --build -d
   ```

   Keycloak tarda entre 30 y 60 segundos en arrancar. La web y la API esperan a que su *healthcheck* esté en verde.

3. Comprobar que los tres contenedores están en ejecución (Keycloak debe aparecer como `healthy`):

   ```powershell
   docker compose ps
   ```

4. Abrir la aplicación en **http://localhost:8000** y pulsar **Iniciar sesión con Keycloak**.

### Usuarios de prueba

Se crean automáticamente desde [keycloak/realm-biblioteca.json](keycloak/realm-biblioteca.json):

| Usuario | Contraseña | Roles |
|---|---|---|
| `ana.estudiante` | `Estudiante123` | estudiante |
| `luis.bibliotecario` | `Biblio123` | bibliotecario |
| `carla.admin` | `Admin123` | admin, bibliotecario |

Para entrar a la **consola de administración de Keycloak** usa http://localhost:8180/admin con el usuario `admin` y la contraseña `admin`. Desde ahí se pueden crear usuarios, asignar roles y ver las sesiones del realm `biblioteca`.

### Configuración

Los valores por defecto ya funcionan en local. Si quieres cambiarlos, crea un archivo `.env` junto a `docker-compose.yml`:

| Variable | Valor por defecto | Descripción |
|---|---|---|
| `KC_ADMIN` / `KC_ADMIN_PASSWORD` | `admin` / `admin` | Administrador inicial de la consola de Keycloak |
| `KEYCLOAK_CLIENT_SECRET` | `biblioteca-web-secreto-dev` | Secreto del cliente `biblioteca-web`. Si lo cambias, cámbialo también en el JSON del realm |
| `SESSION_SECRET` | `cambia-este-secreto-en-produccion` | Clave con la que la web firma su cookie de sesión |

Las URL de Keycloak se configuran en [docker-compose.yml](docker-compose.yml). El navegador usa `http://localhost:8180`, mientras que la web y la API usan la red interna (`http://keycloak:8080`). Con `--hostname=http://localhost:8180` y `--hostname-backchannel-dynamic=true`, todos los tokens llevan el mismo emisor sin importar desde dónde se pidan.

### Probar la API directamente

La documentación interactiva está en http://localhost:8001/docs. Para llamar a la API con un token real:

1. Inicia sesión en la web y abre **Mi sesión**.
2. Pulsa **Copiar token**.
3. Ejecuta en PowerShell:

```powershell
$TOKEN = "pega-aquí-el-token"
curl.exe -s -H "Authorization: Bearer $TOKEN" http://localhost:8001/yo
curl.exe -s -H "Authorization: Bearer $TOKEN" http://localhost:8001/admin/resumen
```

Con el token de `ana.estudiante`, `/yo` responde 200 y `/admin/resumen` responde 403.

| Método y ruta | Rol requerido |
|---|---|
| `GET /salud` | Público |
| `GET /yo`, `GET /libros` | Cualquier usuario autenticado |
| `POST /prestamos`, `GET /prestamos/mios` | `estudiante` |
| `POST /libros`, `GET /prestamos`, `POST /prestamos/{id}/devolucion` | `bibliotecario` |
| `GET /admin/resumen` | `admin` |

### Detener la aplicación

```powershell
docker compose down
```

Los libros y préstamos se guardan en memoria, y Keycloak usa su base de datos de desarrollo dentro del contenedor. Al bajar y volver a levantar los contenedores, todo vuelve a su estado inicial.

## Capturas de pantalla

### 1. Contenedores en ejecución y API protegida

Salida real de `docker compose ps` y de llamadas a la API con `curl`:
- Sin token, la API responde 401.
- Con el token de `ana.estudiante`, `/yo` devuelve sus datos y roles, pero `/admin/resumen` responde 403 porque le falta el rol `admin`.
- Con un token falsificado, la API lo rechaza.

![Docker Compose y API](docs/capturas/00-docker-y-api.png)

### 2. Página de inicio sin sesión

![Inicio sin sesión](docs/capturas/01-inicio.png)

### 3. Inicio de sesión en Keycloak

Al pulsar **Iniciar sesión**, la web redirige a Keycloak. Las credenciales se escriben en Keycloak, no en la aplicación.

![Login de Keycloak](docs/capturas/02-login-keycloak.png)

### 4. Sesión iniciada como estudiante

La barra muestra el nombre y el rol que vienen en el token. El menú solo ofrece las secciones permitidas.

![Inicio del estudiante](docs/capturas/03-inicio-estudiante.png)

### 5. Préstamos del estudiante (rol `estudiante`)

![Mis préstamos](docs/capturas/04-prestamos-estudiante.png)

### 6. Catálogo visto por el estudiante

Cualquier usuario autenticado puede verlo. Solo el estudiante tiene el botón **Solicitar préstamo**, y se desactiva cuando no quedan ejemplares.

![Catálogo del estudiante](docs/capturas/05-catalogo-estudiante.png)

### 7. Acceso denegado por rol

El estudiante escribe a mano `http://localhost:8000/admin` y recibe un **403**, porque esa sección exige el rol `admin`.

![Acceso denegado](docs/capturas/06-acceso-denegado.png)

### 8. Token JWT de la sesión

La página **Mi sesión** muestra el token de acceso emitido por Keycloak: algoritmo RS256, emisor, audiencia `biblioteca-api` y los roles en `realm_access`.

![Mi sesión](docs/capturas/07-mi-sesion-jwt.png)

### 9. Cierre de sesión

Tras **Cerrar sesión**, se cierran la sesión de la web y la de Keycloak, y el usuario vuelve al inicio.

![Logout](docs/capturas/08-logout.png)

### 10. Bibliotecario: registro de un libro

Solo el bibliotecario ve el formulario **Registrar libro**. El libro nuevo aparece al final del catálogo.

![Catálogo del bibliotecario](docs/capturas/09-catalogo-bibliotecario.png)

### 11. Bibliotecario: gestión de préstamos y devoluciones

El bibliotecario ve los préstamos de todos los usuarios y registra devoluciones.

![Gestión de préstamos](docs/capturas/10-gestion-bibliotecario.png)

### 12. Panel de administración (rol `admin`)

Resumen de la biblioteca y sesiones activas en la web. En este caso, la de Carla y una de Ana abierta en otro navegador.

![Administración](docs/capturas/11-admin.png)

### 13. Contraseña incorrecta

Keycloak rechaza el intento. Además, el realm tiene activada la protección contra fuerza bruta: tras 5 fallos bloquea la cuenta temporalmente.

![Contraseña incorrecta](docs/capturas/12-clave-incorrecta.png)

### 14. Roles y usuarios en la consola de Keycloak

![Roles del realm](docs/capturas/13-keycloak-roles.png)

![Usuarios del realm](docs/capturas/14-keycloak-usuarios.png)

## Estructura del proyecto

```
AppDistribuidas-Autenticacion/
├── docker-compose.yml           # Keycloak + web + API
├── keycloak/
│   └── realm-biblioteca.json    # Realm: roles, usuarios de prueba y cliente OIDC
├── web/                         # Aplicación web (FastAPI + Jinja2)
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py              # Rutas, sesiones y control de roles
│       ├── oidc.py              # Cliente OpenID Connect (login, callback, refresh, logout)
│       ├── templates/           # Páginas HTML
│       └── static/estilos.css
├── api/                         # API REST (FastAPI)
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py              # Catálogo y préstamos
│       └── seguridad.py         # Validación del JWT (RS256 + JWKS) y roles
└── docs/capturas/               # Capturas usadas en este README
```

## Solución de problemas

| Problema | Solución |
|---|---|
| `Bind for 0.0.0.0:8180 failed: port is already allocated` | Otro programa usa el puerto. Cambia `"8180:8080"` en `docker-compose.yml` y todas las apariciones de `localhost:8180` |
| La web no arranca: `dependency failed to start: container keycloak is unhealthy` | Keycloak necesita más tiempo o memoria. Ejecuta `docker compose up -d` otra vez o asigna más RAM a Docker Desktop |
| Al volver de Keycloak aparece **No se pudo iniciar sesión** | Abre la web en `http://localhost:8000` y no en `127.0.0.1:8000`. La URL de retorno registrada usa `localhost`, y con otra dirección la cookie de sesión no coincide |
| Tras cambiar el JSON del realm no se ve el cambio | El realm solo se importa si no existe. Ejecuta `docker compose down` y luego `docker compose up -d` |

## Nota de seguridad

Esta configuración es para desarrollo:
- Keycloak corre en modo `start-dev`, sin HTTPS y con su base de datos interna.
- Las contraseñas y secretos de este repositorio son valores de prueba.

En producción habría que usar HTTPS, una base de datos externa (por ejemplo, PostgreSQL), secretos fuera del repositorio y cookies `Secure`.
