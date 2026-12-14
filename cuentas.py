"""Cuentas con Auth0: inicio de sesión, roles y datos del usuario (nombre y DNI).

Roles: admin y usuario. Es admin quien escribe CODIGO_ADMIN; el correo de
SUPER_ADMIN_EMAIL (el dueño) lo es siempre y nadie se lo puede quitar.
El DNI o cédula se puede comparar con el nombre (consulta_dni.py).
Sin AUTH0_DOMAIN y AUTH0_CLIENT_ID las cuentas quedan apagadas.
"""

import base64
import hashlib
import hmac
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
import didit
import identidad
import registro

rutas = APIRouter()

_clientes_jwks: dict[str, jwt.PyJWKClient] = {}
_codigos_fallidos: dict[str, list[float]] = {}
_intentos: dict[str, list[float]] = {}
MAX_FOTO_BYTES = 8 * 1024 * 1024
# Enlaces del QR: código -> (vence, sub, correo). Solo en memoria
_enlaces: dict[str, tuple[float, str, str]] = {}
DURACION_ENLACE = 15 * 60
MAX_INTENTOS = 6  # verificaciones con fotos por cuenta cada hora


def _dueno() -> str:
    return os.environ.get("SUPER_ADMIN_EMAIL", "").strip().lower()


def _comprobar_codigo(sub: str, codigo: str) -> None:
    """Falla si el código de administrador no es el correcto (5 intentos por hora)."""
    esperado = os.environ.get("CODIGO_ADMIN", "").strip()
    if len(esperado) < 8:
        raise HTTPException(403, "El registro de administradores no está activado.")
    fallos = [t for t in _codigos_fallidos.get(sub, []) if time.time() - t < 3600]
    if len(fallos) >= 5:
        raise HTTPException(429, "Demasiados intentos. Prueba dentro de una hora.")
    if not hmac.compare_digest(codigo.strip().encode(), esperado.encode()):
        _codigos_fallidos[sub] = fallos + [time.time()]
        raise HTTPException(403, "El código de administrador no es correcto.")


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
    codigo: str = Form(""),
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
    rol = "usuario"
    if codigo:
        _comprobar_codigo(cuenta["sub"], codigo)
        rol = "admin"
    registro.guardar_usuario({
        "sub": cuenta["sub"], "correo": cuenta["correo"], "nombre": nombre, "dni": dni,
        "rol": rol, "creado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    return _publico({**cuenta, "nombre": nombre, "dni": dni,
                     "rol": "admin" if cuenta["rol"] == "admin" else rol})


@rutas.post("/yo/admin")
def hacerse_admin(codigo: str = Form(...), authorization: str | None = Header(default=None)):
    cuenta = cuenta_actual(authorization)
    if not cuenta["dni"]:
        raise HTTPException(403, "Primero registra tu nombre y DNI.")
    _comprobar_codigo(cuenta["sub"], codigo)
    registro.cambiar_rol(cuenta["correo"], "admin")
    return _publico({**cuenta, "rol": "admin"})


# Marca en la tabla: descarta resultados guardados con otro proveedor
CONSULTA = "consulta"


PROPIA = "propia"


def _cifrador() -> Fernet:
    clave = hashlib.sha256(os.environ["CLAVE_FOTOS"].strip().encode()).digest()
    return Fernet(base64.urlsafe_b64encode(clave))


def _modo() -> str:
    """'propia' (fotos analizadas aquí) si hay CLAVE_FOTOS para cifrarlas;
    'selfie' (Didit) si está configurado; si no, 'consulta'."""
    if len(os.environ.get("CLAVE_FOTOS", "").strip()) >= 16:
        return PROPIA
    configurado = all(os.environ.get(v, "").strip() for v in ("DIDIT_API_KEY", "DIDIT_WORKFLOW_ID"))
    return "selfie" if configurado else "consulta"


def _estado_didit(decision: dict, dni: str) -> str:
    estado = str(decision.get("status", "")).lower()
    if estado == "approved":
        documentos = decision.get("id_verifications") or [{}]
        numero = re.sub(r"\D", "", str(documentos[0].get("document_number", "")))
        # Un DNI de Perú puede traer un dígito verificador al final
        return "verificado" if numero[:len(dni)] == dni and len(numero) <= len(dni) + 1 else "no_coincide"
    if estado in ("declined", "expired", "kyc expired", "abandoned"):
        return "rechazado"
    return "en_revision" if estado == "in review" else "pendiente"


def _datos_documento(decision: dict) -> tuple[str, str]:
    """Nombre y número de documento leídos por Didit ('' si no se pueden usar)."""
    doc = (decision.get("id_verifications") or [{}])[0]
    numero = re.sub(r"\D", "", str(doc.get("document_number") or ""))
    if str(doc.get("issuing_state", "")).upper() == "PER" and len(numero) == 9:
        numero = numero[:8]  # el DNI de Perú trae un dígito verificador al final
    nombre = str(doc.get("full_name") or f"{doc.get('first_name', '')} {doc.get('last_name', '')}")
    nombre = " ".join(re.sub(r"[^\w '\-]|[\d_]", " ", nombre).split()).upper()
    valido = re.fullmatch(r"[0-9]{8,10}", numero) and 5 <= len(nombre) <= 80
    return (nombre, numero) if valido else ("", "")


def _registrar_desde_documento(cuenta: dict, decision: dict) -> str:
    """Crea la cuenta con los datos del documento verificado y devuelve el estado."""
    nombre, dni = _datos_documento(decision)
    if not dni:
        return "sin_datos"
    if registro.dni_en_uso(dni):
        return "duplicado"
    try:
        registro.guardar_usuario({
            "sub": cuenta["sub"], "correo": cuenta["correo"], "nombre": nombre, "dni": dni,
            "rol": "usuario", "creado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
    except Exception:
        if not registro.buscar_usuario(cuenta["sub"]):
            raise
    return "verificado"


def exige_verificacion(cuenta: dict) -> bool:
    """Se exige verificar solo si hay con qué: Didit, o la consulta de su documento."""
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
    if modo == "consulta":
        if previa and previa["session_id"] == CONSULTA:
            return {"estado": previa["estado"], "modo": modo}
        disponible = consulta_dni.disponible(cuenta["dni"])
        return {"estado": "sin_iniciar" if disponible else "no_disponible", "modo": modo}
    if modo == PROPIA:
        # Vale también lo verificado antes con Didit
        verificado = bool(previa and previa["session_id"] != CONSULTA
                          and previa["estado"] == "verificado")
        return {"estado": "verificado" if verificado else "sin_iniciar", "modo": modo}
    if not previa or previa["session_id"] in (CONSULTA, PROPIA):
        return {"estado": "sin_iniciar", "modo": modo}
    if previa["estado"] in ("verificado", "no_coincide", "duplicado", "sin_datos"):
        return {"estado": previa["estado"], "modo": modo}
    try:
        decision = didit.consultar_decision(previa["session_id"])
        if cuenta["dni"]:  # cuenta antigua, con datos escritos a mano
            nuevo = _estado_didit(decision, cuenta["dni"])
        elif str(decision.get("status", "")).lower() == "approved":
            nuevo = _registrar_desde_documento(cuenta, decision)
        else:
            nuevo = _estado_didit(decision, "0")
    except Exception:
        return {"estado": previa["estado"], "modo": modo}
    if nuevo != previa["estado"]:
        registro.guardar_verificacion(cuenta["sub"], previa["session_id"], nuevo)
    return {"estado": nuevo, "modo": modo}


@rutas.post("/verificar-dni/iniciar")
def iniciar_verificacion(authorization: str | None = Header(default=None)):
    cuenta = cuenta_actual(authorization)
    if _modo() != "selfie":
        raise HTTPException(404, "La verificación con selfie no está activada.")
    try:
        volver_a = os.environ.get("URL_PUBLICA", "https://firma-digital-app.vercel.app").rstrip("/")
        sesion = didit.crear_sesion(cuenta["sub"], volver_a)
    except Exception:
        raise HTTPException(502, "No se pudo iniciar la verificación. Intenta más tarde.")
    registro.guardar_verificacion(cuenta["sub"], sesion["session_id"], "pendiente")
    return {"url": sesion["url"]}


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
    authorization: str | None = Header(default=None),
    x_enlace: str | None = Header(default=None),
):
    """Verificación propia. Si todo coincide crea la cuenta y guarda las fotos cifradas."""
    cuenta = _cuenta_de_enlace(x_enlace) if x_enlace else cuenta_actual(authorization)
    if _modo() != PROPIA:
        raise HTTPException(404, "La verificación con fotos no está activada.")
    if _estado(cuenta)["estado"] == "verificado":
        return {"estado": "verificado"}
    _limitar_intentos(cuenta["sub"])

    # El número y el nombre salen del documento; solo si no se leen, se escriben
    dni = cuenta["dni"] or numero.strip()
    if not cuenta["dni"] and dni and not re.fullmatch(r"[0-9]{8}|[0-9]{10}", dni):
        raise HTTPException(400, "Escribe tu DNI de Perú (8 números) o tu cédula de Ecuador (10 números).")
    escrito = "" if cuenta["nombre"] else " ".join(nombre.split()).upper()
    if escrito and not (5 <= len(escrito) <= 80 and re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)+", escrito)):
        raise HTTPException(400, "Escribe tus nombres y apellidos, solo con letras.")

    fotos = []
    for archivo in (documento, selfie, reverso):
        datos = archivo.file.read(MAX_FOTO_BYTES + 1)
        if not datos or len(datos) > MAX_FOTO_BYTES:
            raise HTTPException(413, "Cada foto debe pesar menos de 8 MB.")
        fotos.append(datos)
    try:
        estado, leido = identidad.revisar(fotos[0], fotos[1], dni, escrito, fotos[2])
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception:
        raise HTTPException(502, "No se pudieron revisar las fotos. Intenta de nuevo.")
    if estado != "verificado":
        return {"estado": estado}

    dni = leido["numero"]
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
        return {"estado": "nombre_no_leido", "numero": dni}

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
        raise HTTPException(404, "Usa la verificación con selfie.")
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
