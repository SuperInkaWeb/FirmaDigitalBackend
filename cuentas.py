"""Cuentas con Auth0: inicio de sesión, roles y datos del usuario (nombre y DNI).

Roles: super_admin (el correo de SUPER_ADMIN_EMAIL), admin y usuario.
El DNI o cédula se puede comparar con el nombre (consulta_dni.py).
Sin AUTH0_DOMAIN y AUTH0_CLIENT_ID las cuentas quedan apagadas.
"""

import os
import re
from datetime import datetime, timezone

import jwt
from fastapi import APIRouter, Form, Header, HTTPException

import consulta_dni
import registro

rutas = APIRouter()

_clientes_jwks: dict[str, jwt.PyJWKClient] = {}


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
    es_super = correo == os.environ.get("SUPER_ADMIN_EMAIL", "").strip().lower()
    return {
        "sub": datos["sub"],
        "correo": correo,
        "nombre": guardado.get("nombre", ""),
        "dni": guardado.get("dni", ""),
        "rol": "super_admin" if es_super else guardado.get("rol", "usuario"),
    }


def _publico(cuenta: dict) -> dict:
    return {k: cuenta[k] for k in ("correo", "nombre", "dni", "rol")}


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
    return _publico({**cuenta, "nombre": nombre, "dni": dni})


# Marca en la tabla: descarta resultados guardados con otro proveedor
CONSULTA = "consulta"


@rutas.get("/verificar-dni/estado")
def estado_verificacion(authorization: str | None = Header(default=None)):
    cuenta = cuenta_actual(authorization)
    previa = registro.buscar_verificacion(cuenta["sub"])
    if previa and previa["session_id"] == CONSULTA:
        return {"estado": previa["estado"]}
    return {"estado": "sin_iniciar" if consulta_dni.disponible(cuenta["dni"]) else "no_disponible"}


@rutas.post("/verificar-dni")
def verificar_dni(authorization: str | None = Header(default=None)):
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
    if cuenta_actual(authorization)["rol"] not in ("admin", "super_admin"):
        raise HTTPException(403, "Solo un administrador puede ver los usuarios.")
    superior = os.environ.get("SUPER_ADMIN_EMAIL", "").strip().lower()
    return [
        {**u, "rol": "super_admin" if u["correo"] == superior else u["rol"]}
        for u in registro.listar_usuarios()
    ]


@rutas.post("/usuarios/rol")
def cambiar_rol(
    correo: str = Form(...),
    rol: str = Form(...),
    authorization: str | None = Header(default=None),
):
    if cuenta_actual(authorization)["rol"] != "super_admin":
        raise HTTPException(403, "Solo el super administrador puede cambiar roles.")
    if rol not in ("admin", "usuario"):
        raise HTTPException(400, "Rol no válido.")
    registro.cambiar_rol(correo.strip().lower(), rol)
    return {"ok": True}
