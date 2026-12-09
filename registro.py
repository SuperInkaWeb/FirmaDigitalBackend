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

_preparado = False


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


def _ejecutar(consulta: str, valores: tuple = (), una: bool = False):
    global _preparado
    conexion = _conectar()
    try:
        cursor = conexion.cursor()
        if not _preparado:
            cursor.execute(_CREAR_TABLA)
            cursor.execute(_CREAR_INDICE)
            _preparado = True
        cursor.execute(_sql(consulta), valores)
        fila = cursor.fetchone() if una else None
        conexion.commit()
        return fila
    finally:
        conexion.close()


def guardar(registro: dict) -> None:
    _ejecutar(
        f"INSERT INTO firmas ({', '.join(_CAMPOS)}) VALUES ({', '.join(['%s'] * len(_CAMPOS))})",
        tuple(registro[c] for c in _CAMPOS),
    )


def _a_dict(fila) -> dict | None:
    return dict(zip(_CAMPOS, fila)) if fila else None


def buscar_codigo(codigo: str) -> dict | None:
    return _a_dict(_ejecutar(
        f"SELECT {', '.join(_CAMPOS)} FROM firmas WHERE codigo = %s", (codigo,), una=True))


def buscar_huella(huella: str) -> dict | None:
    return _a_dict(_ejecutar(
        f"SELECT {', '.join(_CAMPOS)} FROM firmas WHERE huella = %s", (huella,), una=True))
