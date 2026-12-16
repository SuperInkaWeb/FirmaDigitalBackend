"""Cuentas con Auth0: inicio de sesión, roles y datos del usuario (nombre y DNI).

Roles: admin y usuario. Todos entran como usuario; el correo de SUPER_ADMIN_EMAIL (el dueño)
es admin siempre y nadie se lo puede quitar, y un admin puede cambiar el rol de los demás.
El DNI o cédula se puede comparar con el nombre (consulta_dni.py).
Sin AUTH0_DOMAIN y AUTH0_CLIENT_ID las cuentas quedan apagadas.
"""

import base64
import hashlib
import io
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

import jwt
import qrcode
from cryptography.fernet import Fernet
from fastapi import APIRouter, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import Response

import consulta_dni
import identidad
import registro

rutas = APIRouter()

_clientes_jwks: dict[str, jwt.PyJWKClient] = {}
_intentos: dict[str, list[float]] = {}
MAX_FOTO_BYTES = 8 * 1024 * 1024
# Enlaces del QR: código -> (vence, sub, correo). Solo en memoria
_enlaces: dict[str, tuple[float, str, str]] = {}
DURACION_ENLACE = 15 * 60
MAX_INTENTOS = 6  # verificaciones con fotos por cuenta cada hora


def _dueno() -> str:
    return os.environ.get("SUPER_ADMIN_EMAIL", "").strip().lower()


def _config() -> tuple[str, str]:
    return (os.environ.get("AUTH0_DOMAIN", "").strip(),
            os.environ.get("AUTH0_CLIENT_ID", "").strip())


def activas() -> bool:
    return all(_config())


def _clave_publica(dominio: str, token: str):
    cliente = _clientes_jwks.setdefault(
        dominio, jwt.PyJWKClient(f"https://{dominio}/.well-known/jwks.json"))
    return cliente.get_signing_key_from_jwt(token).key


def cuenta_actual(autorizacion: str | None) -> dict:
    """Comprueba el token de Auth0 y devuelve la cuenta, con su rol."""
    dominio, client_id = _config()
    if not (dominio and client_id and registro.activo()):
        raise HTTPException(404, "El inicio de sesión con cuenta no está activado.")
    token = (autorizacion or "").removeprefix("Bearer ").strip()
    try:
        datos = jwt.decode(
            token, _clave_publica(dominio, token), algorithms=["RS256"],
            audience=client_id, issuer=f"https://{dominio}/",
            options={"require": ["exp", "sub"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(401, "La sesión no es válida. Vuelve a iniciar sesión.")
    correo = str(datos.get("email", "")).lower()
    if not correo or datos.get("email_verified") is not True:
        raise HTTPException(403, "Confirma tu correo (revisa tu bandeja) y vuelve a entrar.")

    guardado = registro.buscar_usuario(datos["sub"]) or {}
    return {
        "sub": datos["sub"],
        "correo": correo,
        "nombre": guardado.get("nombre", ""),
        "dni": guardado.get("dni", ""),
        "rol": "admin" if correo == _dueno() else guardado.get("rol", "usuario"),
    }


def _publico(cuenta: dict) -> dict:
    datos = {k: cuenta[k] for k in ("correo", "nombre", "dni", "rol")}
    datos["puede_firmar"] = bool(cuenta["dni"]) and puede_firmar(cuenta)
    return datos


@rutas.get("/yo")
def ver_cuenta(authorization: str | None = Header(default=None)):
    return _publico(cuenta_actual(authorization))


@rutas.post("/yo")
def guardar_datos(
    nombre: str = Form(...),
    dni: str = Form(...),
    authorization: str | None = Header(default=None),
):
    cuenta = cuenta_actual(authorization)
    if _modo() != "consulta":
        raise HTTPException(403, "Tu nombre y documento salen de la verificación de identidad.")
    if cuenta["dni"]:
        raise HTTPException(409, "Tus datos ya están guardados y no se pueden cambiar.")
    nombre = " ".join(nombre.split()).upper()
    dni = dni.strip()
    if not (5 <= len(nombre) <= 80 and re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)+", nombre)):
        raise HTTPException(400, "Escribe tu nombre y apellido, solo con letras.")
    if not re.fullmatch(r"[0-9]{8,10}", dni):
        raise HTTPException(400, "El DNI o cédula debe tener de 8 a 10 números.")
    if registro.dni_en_uso(dni):
        raise HTTPException(409, "Ese DNI ya está registrado en otra cuenta.")
    registro.guardar_usuario({
        "sub": cuenta["sub"], "correo": cuenta["correo"], "nombre": nombre, "dni": dni,
        "rol": "usuario", "creado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    return _publico({**cuenta, "nombre": nombre, "dni": dni,
                     "rol": "admin" if cuenta["rol"] == "admin" else "usuario"})


# Marca en la tabla: descarta resultados guardados con otro proveedor
CONSULTA = "consulta"


PROPIA = "propia"


def _con_pais(pais: str, numero: str) -> str:
    """Cómo se guarda el documento. Los que no son de Ecuador ni Perú llevan el país
    delante, porque su número puede ser igual al de otra persona de otro país."""
    return numero if pais in ("EC", "PE") else f"{pais}-{numero}"


def _separar_pais(dni: str) -> tuple[str, str]:
    if "-" in dni:
        pais, numero = dni.split("-", 1)
        return pais, numero
    return ("PE" if len(dni) == 8 else "EC"), dni


def _cifrador() -> Fernet:
    clave = hashlib.sha256(os.environ["CLAVE_FOTOS"].strip().encode()).digest()
    return Fernet(base64.urlsafe_b64encode(clave))


def _modo() -> str:
    """'propia' (fotos analizadas aquí) si hay CLAVE_FOTOS para cifrarlas; si no,
    'consulta' (solo se compara el nombre con el número de documento)."""
    return PROPIA if len(os.environ.get("CLAVE_FOTOS", "").strip()) >= 16 else "consulta"


def exige_verificacion(cuenta: dict) -> bool:
    """Se exige verificar solo si hay con qué: las fotos, o la consulta de su documento."""
    return _modo() != "consulta" or consulta_dni.disponible(cuenta["dni"])


def puede_firmar(cuenta: dict) -> bool:
    return not exige_verificacion(cuenta) or _estado(cuenta)["estado"] == "verificado"


def exigir_verificacion(cuenta: dict) -> None:
    if not puede_firmar(cuenta):
        raise HTTPException(403, "Para firmar, primero verifica tu identidad en tu cuenta.")


@rutas.get("/verificar-dni/estado")
def estado_verificacion(authorization: str | None = Header(default=None)):
    return _estado(cuenta_actual(authorization))


def _estado(cuenta: dict) -> dict:
    modo = _modo()
    previa = registro.buscar_verificacion(cuenta["sub"])
    if modo == PROPIA:
        # Vale también lo verificado antes con el proveedor anterior
        verificado = bool(previa and previa["session_id"] != CONSULTA
                          and previa["estado"] == "verificado")
        return {"estado": "verificado" if verificado else "sin_iniciar", "modo": modo}
    if previa and previa["session_id"] == CONSULTA:
        return {"estado": previa["estado"], "modo": modo}
    disponible = consulta_dni.disponible(cuenta["dni"])
    return {"estado": "sin_iniciar" if disponible else "no_disponible", "modo": modo}


def _limitar_intentos(sub: str) -> None:
    recientes = [t for t in _intentos.get(sub, []) if time.time() - t < 3600]
    if len(recientes) >= MAX_INTENTOS:
        raise HTTPException(429, "Demasiados intentos. Prueba dentro de una hora.")
    _intentos[sub] = recientes + [time.time()]


def _cuenta_de_enlace(codigo: str) -> dict:
    """La cuenta que creó el QR (solo sirve para subir sus fotos)."""
    enlace = _enlaces.get(codigo)
    if not enlace or enlace[0] < time.time():
        raise HTTPException(401, "Este enlace ya no sirve. Genera otro QR en tu computadora.")
    _, sub, correo = enlace
    guardado = registro.buscar_usuario(sub) or {}
    return {"sub": sub, "correo": correo, "nombre": guardado.get("nombre", ""),
            "dni": guardado.get("dni", ""), "rol": guardado.get("rol", "usuario")}


@rutas.post("/verificar-identidad/enlace")
def crear_enlace(authorization: str | None = Header(default=None)):
    cuenta = cuenta_actual(authorization)
    if _modo() != PROPIA:
        raise HTTPException(404, "La verificación con fotos no está activada.")
    ahora = time.time()
    for codigo, (vence, sub, _) in list(_enlaces.items()):
        if vence < ahora or sub == cuenta["sub"]:  # un solo enlace vivo por cuenta
            del _enlaces[codigo]
    # Mientras la persona toma las fotos se van cargando los modelos
    threading.Thread(target=identidad.preparar, daemon=True).start()
    codigo = secrets.token_urlsafe(24)
    _enlaces[codigo] = (ahora + DURACION_ENLACE, cuenta["sub"], cuenta["correo"])
    return {"codigo": codigo}


@rutas.get("/verificar-identidad/enlace")
def ver_enlace(x_enlace: str | None = Header(default=None)):
    cuenta = _cuenta_de_enlace(x_enlace or "")
    base = os.environ.get("URL_PUBLICA", "https://firma-digital-app.vercel.app").rstrip("/")
    imagen = io.BytesIO()
    # El QR lleva a la misma página en el celular
    qrcode.make(f"{base}/verificacion?desde=qr#{x_enlace}", border=2).save(imagen, format="PNG")
    return {"correo": cuenta["correo"], "tiene_datos": bool(cuenta["dni"]),
            "estado": _estado(cuenta)["estado"],
            "qr": "data:image/png;base64," + base64.b64encode(imagen.getvalue()).decode()}


@rutas.post("/verificar-identidad")
def verificar_identidad(
    documento: UploadFile = File(...),
    selfie: UploadFile = File(...),
    reverso: UploadFile = File(...),
    numero: str = Form(""),
    nombre: str = Form(""),
    pais: str = Form(""),
    authorization: str | None = Header(default=None),
    x_enlace: str | None = Header(default=None),
):
    """Verificación propia. Si todo coincide crea la cuenta y guarda las fotos cifradas."""
    cuenta = _cuenta_de_enlace(x_enlace) if x_enlace else cuenta_actual(authorization)
    if _modo() != PROPIA:
        raise HTTPException(404, "La verificación con fotos no está activada.")
    if _estado(cuenta)["estado"] == "verificado":
        return {"estado": "verificado"}
    # El país se lee del documento. Solo se usa el que se escribe si es otro de los
    # admitidos, o el de la cuenta si ya tiene número
    if pais in identidad.PAISES:
        pais = ""
    if cuenta["dni"]:
        pais, numero = _separar_pais(cuenta["dni"])
    otro = bool(pais) and pais not in identidad.PAISES
    numero = re.sub(r"[\s.\-/]", "", numero).upper()
    if otro and not (re.fullmatch(r"[A-Z]{2}", pais) and re.fullmatch(r"(?=(?:[A-Z]*[0-9]){4})[A-Z0-9]{5,20}", numero)):
        raise HTTPException(400, "Revisa el país y el número de tu documento.")
    _limitar_intentos(cuenta["sub"])

    # El número y el nombre salen del documento; solo si no se leen, se escriben
    if not cuenta["dni"] and not otro and numero and not re.fullmatch(r"[0-9]{6,10}", numero):
        raise HTTPException(400, "Escribe el número de tu documento, solo con números.")
    escrito = "" if cuenta["nombre"] else " ".join(nombre.split()).upper()
    if escrito and not (5 <= len(escrito) <= 80 and re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)+", escrito)):
        raise HTTPException(400, "Escribe tus nombres y apellidos, solo con letras.")
    if otro and not (escrito or cuenta["nombre"]):
        raise HTTPException(400, "Escribe tus nombres y apellidos.")

    fotos = []
    for archivo in (documento, selfie, reverso):
        datos = archivo.file.read(MAX_FOTO_BYTES + 1)
        if not datos or len(datos) > MAX_FOTO_BYTES:
            raise HTTPException(413, "Cada foto debe pesar menos de 8 MB.")
        fotos.append(datos)
    try:
        estado, leido = identidad.revisar(fotos[0], fotos[1], numero,
                                          cuenta["nombre"] if otro and cuenta["nombre"] else escrito, fotos[2], pais)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception:
        raise HTTPException(502, "No se pudieron revisar las fotos. Intenta de nuevo.")
    if estado != "verificado":
        return {"estado": estado}

    dni = cuenta["dni"] or _con_pais(leido["pais"], leido["numero"])
    if not cuenta["dni"] and registro.dni_en_uso(dni):
        raise HTTPException(409, "Ese documento ya está registrado en otra cuenta.")
    nombre_oficial = cuenta["nombre"]
    if not nombre_oficial and consulta_dni.disponible(dni):
        try:
            nombre_oficial = consulta_dni.buscar_nombre(dni)
        except Exception:
            raise HTTPException(502, "No se pudo consultar el documento. Intenta más tarde.")
        if not nombre_oficial:
            return {"estado": "no_encontrado"}
    nombre_oficial = nombre_oficial or escrito or leido["nombre"]
    if not nombre_oficial:
        return {"estado": "nombre_no_leido", "numero": leido["numero"]}

    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cifrador = _cifrador()
    frente, cara, atras = (cifrador.encrypt(identidad.reducir(f)) for f in fotos)
    registro.guardar_fotos(cuenta["sub"], frente, atras, cara, ahora)
    if not cuenta["dni"]:
        registro.guardar_usuario({
            "sub": cuenta["sub"], "correo": cuenta["correo"], "nombre": nombre_oficial,
            "dni": dni, "rol": "usuario", "creado": ahora,
        })
    registro.guardar_verificacion(cuenta["sub"], PROPIA, "verificado")
    return {"estado": "verificado"}


@rutas.get("/usuarios/foto")
def ver_foto(correo: str, tipo: str, authorization: str | None = Header(default=None)):
    """Solo administradores: foto del documento o selfie de una cuenta."""
    if cuenta_actual(authorization)["rol"] != "admin":
        raise HTTPException(403, "Solo un administrador puede ver las fotos.")
    fotos = registro.buscar_fotos(correo.strip().lower())
    if not fotos or tipo not in fotos or _modo() != PROPIA:
        raise HTTPException(404, "No hay fotos guardadas de esa cuenta.")
    return Response(_cifrador().decrypt(fotos[tipo]), media_type="image/jpeg",
                    headers={"Cache-Control": "no-store"})


@rutas.post("/verificar-dni")
def verificar_dni(authorization: str | None = Header(default=None)):
    if _modo() != "consulta":
        raise HTTPException(404, "Usa la verificación con fotos.")
    estado = estado_verificacion(authorization)["estado"]
    if estado != "sin_iniciar":
        return {"estado": estado}  # ya resuelto: no gasta otra consulta
    cuenta = cuenta_actual(authorization)
    try:
        resultado = consulta_dni.comprobar(cuenta["dni"], cuenta["nombre"])
    except Exception:
        raise HTTPException(502, "No se pudo consultar el documento. Intenta más tarde.")
    if resultado is None:
        return {"estado": "no_encontrado"}
    estado = "verificado" if resultado else "no_coincide"
    registro.guardar_verificacion(cuenta["sub"], CONSULTA, estado)
    return {"estado": estado}


@rutas.get("/usuarios")
def ver_usuarios(authorization: str | None = Header(default=None)):
    if cuenta_actual(authorization)["rol"] != "admin":
        raise HTTPException(403, "Solo un administrador puede ver los usuarios.")
    return [
        {**u, "rol": "admin" if u["correo"] == _dueno() else u["rol"],
         "fijo": u["correo"] == _dueno()}
        for u in registro.listar_usuarios()
    ]


@rutas.post("/usuarios/rol")
def cambiar_rol(
    correo: str = Form(...),
    rol: str = Form(...),
    authorization: str | None = Header(default=None),
):
    if cuenta_actual(authorization)["rol"] != "admin":
        raise HTTPException(403, "Solo un administrador puede cambiar roles.")
    if rol not in ("admin", "usuario"):
        raise HTTPException(400, "Rol no válido.")
    if correo.strip().lower() == _dueno():
        raise HTTPException(403, "El rol del dueño no se puede cambiar.")
    registro.cambiar_rol(correo.strip().lower(), rol)
    return {"ok": True}
