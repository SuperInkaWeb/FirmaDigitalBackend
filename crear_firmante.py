"""
Crea la clave personal de un firmante (firma simple NO acreditada).

Uso (desde la carpeta firma-app):
    venv\\Scripts\\python.exe backend\\crear_firmante.py "NOMBRE COMPLETO" "DNI o cédula" ["Lugar"]

Muestra:
- La CLAVE que se le entrega al firmante, en privado.
- La línea que se agrega a la variable FIRMANTES en Render (lleva solo el
  hash, o huella, de la clave, nunca la clave misma).
"""

import hashlib
import json
import secrets
import sys


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) not in (3, 4):
        print('Uso: python crear_firmante.py "NOMBRE COMPLETO" "IDENTIFICACION" ["LUGAR"]')
        sys.exit(1)
    nombre = sys.argv[1].strip().upper()
    identificacion = sys.argv[2].strip()
    clave = secrets.token_urlsafe(12)
    entrada = {
        "nombre": nombre,
        "identificacion": identificacion,
        "clave_sha256": hashlib.sha256(clave.encode("utf-8")).hexdigest(),
    }
    if len(sys.argv) == 4:
        entrada["lugar"] = sys.argv[3].strip()
    print("\nClave para entregar al firmante (en privado):")
    print(f"  {clave}\n")
    print("Valor para la variable FIRMANTES en Render (si hay varios, van separados por coma dentro de [ ]):")
    print("  " + json.dumps([entrada]))


if __name__ == "__main__":
    main()
