"""Copia de seguridad de la base de datos (PostgreSQL) y su restauración.

    python respaldo.py guardar copia.sql
    python respaldo.py restaurar copia.sql

La cadena de conexión se toma de DATABASE_URL o se pide al ejecutar (no se
muestra en pantalla). La copia contiene datos personales: nombres, documentos,
correos y fotos cifradas. Guardarla en un lugar privado, nunca en GitHub.
"""

import getpass
import os
import sys

import psycopg
from psycopg import sql

import registro

TABLAS = ("firmas", "usuarios", "verificaciones", "fotos", "fotos_reverso")
ESQUEMA = (registro._CREAR_TABLA, registro._CREAR_INDICE, registro._CREAR_USUARIOS,
           registro._CREAR_VERIFICACIONES, registro._CREAR_FOTOS, registro._CREAR_REVERSOS)


def guardar(url: str, archivo: str) -> None:
    with psycopg.connect(url) as conexion, open(archivo, "w", encoding="utf-8", newline="\n") as salida:
        salida.write("-- Copia de seguridad de Firma App\n")
        for crear in ESQUEMA:
            conexion.execute(crear)  # por si alguna tabla todavía no existe
            salida.write(crear.strip() + ";\n\n")
        for tabla in TABLAS:
            cursor = conexion.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(tabla)))
            columnas = sql.SQL(", ").join(sql.Identifier(c.name) for c in cursor.description)
            total = 0
            for fila in cursor:
                orden = sql.SQL("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT DO NOTHING;").format(
                    sql.Identifier(tabla), columnas, sql.SQL(", ").join(map(sql.Literal, fila)))
                salida.write(orden.as_string(conexion) + "\n")
                total += 1
            print(f"{tabla}: {total} filas")
    print("Copia guardada en", archivo)


def restaurar(url: str, archivo: str) -> None:
    """Crea las tablas que falten y agrega las filas. No borra ni reemplaza nada."""
    with open(archivo, encoding="utf-8") as entrada:
        contenido = entrada.read()
    with psycopg.connect(url) as conexion:  # todo o nada
        conexion.execute(contenido)
    print("Restauración terminada")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("guardar", "restaurar"):
        sys.exit(__doc__)
    direccion = os.environ.get("DATABASE_URL", "").strip() or getpass.getpass(
        "Pega la cadena de conexión de la base y pulsa Enter (no se verá): ").strip()
    try:
        (guardar if sys.argv[1] == "guardar" else restaurar)(direccion, sys.argv[2])
    except psycopg.OperationalError:
        sys.exit("No se pudo conectar. Revisa la cadena de conexión.")
