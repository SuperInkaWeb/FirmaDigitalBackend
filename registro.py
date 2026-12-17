"""Registro de firmas: guarda QUIÉN firmó, CUÁNDO y la HUELLA (SHA-256) del PDF
firmado, para que cualquiera pueda comprobar después que un documento es
auténtico y no fue modificado.

No guarda el PDF, ni certificados, ni contraseñas.

- En producción usa PostgreSQL (variable DATABASE_URL, por ejemplo de Neon).
- En tu PC, si no hay DATABASE_URL, usa un archivo local (registro_local.db).
- En Render sin DATABASE_URL el registro queda apagado (su disco se borra en
  cada despliegue y los QR quedarían apuntando a registros perdidos).
"""

import os
import sqlite3
from pathlib import Path

ARCHIVO_LOCAL = Path(__file__).with_name("registro_local.db")

_CREAR_TABLA = """
CREATE TABLE IF NOT EXISTS firmas (
    codigo         TEXT PRIMARY KEY,
    huella         TEXT NOT NULL,
    firmante       TEXT NOT NULL,
    identificacion TEXT NOT NULL,
    tipo           TEXT NOT NULL,
    documento      TEXT NOT NULL,
    lugar          TEXT NOT NULL,
    razon          TEXT NOT NULL,
    fecha          TEXT NOT NULL
)
"""
_CREAR_INDICE = "CREATE INDEX IF NOT EXISTS firmas_huella ON firmas (huella)"
_CAMPOS = ("codigo", "huella", "firmante", "identificacion", "tipo",
           "documento", "lugar", "razon", "fecha")

_CREAR_USUARIOS = """
CREATE TABLE IF NOT EXISTS usuarios (
    sub    TEXT PRIMARY KEY,
    correo TEXT NOT NULL,
    nombre TEXT NOT NULL,
    dni    TEXT NOT NULL UNIQUE,
    rol    TEXT NOT NULL,
    creado TEXT NOT NULL
)
"""
_CAMPOS_USUARIO = ("sub", "correo", "nombre", "dni", "rol", "creado")

_CREAR_VERIFICACIONES = """
CREATE TABLE IF NOT EXISTS verificaciones (
    sub        TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    estado     TEXT NOT NULL
)
"""

# Fotos de documento y selfie de las cuentas verificadas, siempre cifradas
_CREAR_FOTOS = """
CREATE TABLE IF NOT EXISTS fotos (
    sub       TEXT PRIMARY KEY,
    documento BYTEA NOT NULL,
    selfie    BYTEA NOT NULL,
    creado    TEXT NOT NULL
)
"""

_CREAR_REVERSOS = """
CREATE TABLE IF NOT EXISTS fotos_reverso (
    sub    TEXT PRIMARY KEY,
    imagen BYTEA NOT NULL
)
"""

_preparado = False


def _agregar_correo(cursor) -> None:
    """Las tablas creadas antes no tienen la columna del correo: se agrega una vez."""
    if _url():
        cursor.execute("ALTER TABLE firmas ADD COLUMN IF NOT EXISTS correo TEXT NOT NULL DEFAULT ''")
        return
    cursor.execute("PRAGMA table_info(firmas)")
    if "correo" not in [c[1] for c in cursor.fetchall()]:
        cursor.execute("ALTER TABLE firmas ADD COLUMN correo TEXT NOT NULL DEFAULT ''")


def _url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def activo() -> bool:
    """True si hay dónde guardar las firmas."""
    return bool(_url()) or not os.environ.get("RENDER")


def _conectar():
    if _url():
        import psycopg  # solo hace falta en producción
        return psycopg.connect(_url(), connect_timeout=15)
    return sqlite3.connect(ARCHIVO_LOCAL)


def _sql(consulta: str) -> str:
    # PostgreSQL usa %s y SQLite usa ? para los valores
    return consulta if _url() else consulta.replace("%s", "?")


def _ejecutar(consulta: str, valores: tuple = (), una: bool = False, todas: bool = False):
    global _preparado
    conexion = _conectar()
    try:
        cursor = conexion.cursor()
        if not _preparado:
            cursor.execute(_CREAR_TABLA)
            cursor.execute(_CREAR_INDICE)
            _agregar_correo(cursor)
            cursor.execute(_CREAR_USUARIOS)
            cursor.execute(_CREAR_VERIFICACIONES)
            cursor.execute(_CREAR_FOTOS)
            cursor.execute(_CREAR_REVERSOS)
            _preparado = True
        cursor.execute(_sql(consulta), valores)
        fila = cursor.fetchone() if una else cursor.fetchall() if todas else None
        conexion.commit()
        return fila
    finally:
        conexion.close()


def guardar(registro: dict, correo: str = "") -> None:
    """El correo dice qué cuenta firmó. No sale en la verificación pública:
    sirve para encontrar y borrar las firmas de una cuenta."""
    _ejecutar(
        f"INSERT INTO firmas ({', '.join(_CAMPOS)}, correo) "
        f"VALUES ({', '.join(['%s'] * (len(_CAMPOS) + 1))})",
        tuple(registro[c] for c in _CAMPOS) + (correo,),
    )


def _a_dict(fila) -> dict | None:
    return dict(zip(_CAMPOS, fila)) if fila else None


def buscar_codigo(codigo: str) -> dict | None:
    return _a_dict(_ejecutar(
        f"SELECT {', '.join(_CAMPOS)} FROM firmas WHERE codigo = %s", (codigo,), una=True))


def buscar_huella(huella: str) -> dict | None:
    return _a_dict(_ejecutar(
        f"SELECT {', '.join(_CAMPOS)} FROM firmas WHERE huella = %s", (huella,), una=True))


def guardar_usuario(usuario: dict) -> None:
    _ejecutar(
        f"INSERT INTO usuarios ({', '.join(_CAMPOS_USUARIO)}) "
        f"VALUES ({', '.join(['%s'] * len(_CAMPOS_USUARIO))})",
        tuple(usuario[c] for c in _CAMPOS_USUARIO),
    )


def buscar_usuario(sub: str) -> dict | None:
    fila = _ejecutar(
        f"SELECT {', '.join(_CAMPOS_USUARIO)} FROM usuarios WHERE sub = %s", (sub,), una=True)
    return dict(zip(_CAMPOS_USUARIO, fila)) if fila else None


def dni_en_uso(dni: str) -> bool:
    return _ejecutar("SELECT 1 FROM usuarios WHERE dni = %s", (dni,), una=True) is not None


def listar_usuarios() -> list[dict]:
    campos = ("correo", "nombre", "dni", "rol")
    filas = _ejecutar(
        f"SELECT {', '.join(campos)}, EXISTS (SELECT 1 FROM fotos WHERE fotos.sub = usuarios.sub) "
        "FROM usuarios ORDER BY creado", todas=True)
    return [{**dict(zip(campos, f)), "fotos": bool(f[-1])} for f in filas]


def cambiar_rol(correo: str, rol: str) -> None:
    _ejecutar("UPDATE usuarios SET rol = %s WHERE correo = %s", (rol, correo))


def guardar_verificacion(sub: str, session_id: str, estado: str) -> None:
    _ejecutar(
        "INSERT INTO verificaciones (sub, session_id, estado) VALUES (%s, %s, %s) "
        "ON CONFLICT (sub) DO UPDATE SET session_id = excluded.session_id, estado = excluded.estado",
        (sub, session_id, estado),
    )


def guardar_fotos(sub: str, documento: bytes, reverso: bytes, selfie: bytes, creado: str) -> None:
    _ejecutar(
        "INSERT INTO fotos_reverso (sub, imagen) VALUES (%s, %s) "
        "ON CONFLICT (sub) DO UPDATE SET imagen = excluded.imagen", (sub, reverso))
    _ejecutar(
        "INSERT INTO fotos (sub, documento, selfie, creado) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (sub) DO UPDATE SET documento = excluded.documento, "
        "selfie = excluded.selfie, creado = excluded.creado",
        (sub, documento, selfie, creado),
    )


def buscar_fotos(correo: str) -> dict | None:
    fila = _ejecutar(
        "SELECT f.documento, f.selfie, r.imagen FROM fotos f JOIN usuarios u ON u.sub = f.sub "
        "LEFT JOIN fotos_reverso r ON r.sub = f.sub "
        "WHERE u.correo = %s ORDER BY f.creado DESC", (correo,), una=True)
    if not fila:
        return None
    fotos = {"documento": bytes(fila[0]), "selfie": bytes(fila[1])}
    if fila[2] is not None:
        fotos["reverso"] = bytes(fila[2])
    return fotos


def buscar_verificacion(sub: str) -> dict | None:
    fila = _ejecutar("SELECT session_id, estado FROM verificaciones WHERE sub = %s", (sub,), una=True)
    return {"session_id": fila[0], "estado": fila[1]} if fila else None
