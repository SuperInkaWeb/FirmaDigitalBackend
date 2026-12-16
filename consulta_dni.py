"""Comprueba que un número de documento exista y esté a nombre de la persona.

Perú (8 números): Factiliza, intermediario de fuentes públicas, no es RENIEC.
Ecuador (10 números): Datacil, que indica el Registro Civil como fuente.

NO prueba que quien usa la cuenta sea el titular. De la respuesta solo se usa
el nombre: lo demás no se guarda ni se registra.
"""

import json
import os
import unicodedata
import urllib.error
import urllib.request

# largo del número -> (dirección, variable con la clave)
SERVICIOS = {
    8: ("https://api.factiliza.com/v1/dni/info/", "FACTILIZA_TOKEN"),
    10: ("https://api.datacil.com/v1/ecuador/data/name/", "DATACIL_TOKEN"),
}


def disponible(documento: str) -> bool:
    # Solo Ecuador y Perú; los de otros países llevan prefijo (CO-..., AR-...)
    servicio = SERVICIOS.get(len(documento)) if documento.isdigit() else None
    return bool(servicio and os.environ.get(servicio[1], "").strip())


def _consultar(documento: str) -> dict | None:
    url, variable = SERVICIOS[len(documento)]
    pedido = urllib.request.Request(
        url + documento,
        headers={
            "Authorization": f"Bearer {os.environ[variable].strip()}",
            "User-Agent": "firma-app",
        },
    )
    try:
        with urllib.request.urlopen(pedido, timeout=20) as respuesta:
            cuerpo = json.load(respuesta)
    except urllib.error.HTTPError as error:
        # Datacil responde 400 si el dígito verificador de la cédula está mal
        if error.code == 404 or (error.code == 400 and len(documento) == 10):
            return None
        raise
    if not cuerpo.get("success"):
        raise ValueError("Respuesta sin datos")
    return cuerpo.get("data") or {}


def buscar_nombre(documento: str) -> str | None:
    """Nombre registrado para ese número, o None si no se encuentra."""
    datos = _consultar(documento)
    if datos is None:
        return None
    if len(documento) == 8:
        partes = [datos["nombres"], datos["apellido_paterno"], datos.get("apellido_materno") or ""]
        return " ".join(" ".join(partes).split()).upper()
    return " ".join(datos["nombre"].replace(",", " ").split()).upper()


def comprobar(documento: str, nombre: str) -> bool | None:
    """True si el nombre coincide, False si no, None si el número no aparece."""
    datos = _consultar(documento)
    if datos is None:
        return None

    mias = _palabras(nombre)
    if len(documento) == 8:
        nombres = set(_palabras(datos["nombres"]))
        paterno = set(_palabras(datos["apellido_paterno"]))
        todas = nombres | paterno | set(_palabras(datos.get("apellido_materno") or ""))
    else:
        # Un solo texto, con los apellidos primero
        oficial = _palabras(datos["nombre"])
        paterno = set(oficial[:1])
        nombres = set(oficial[2:] if len(oficial) > 3 else oficial[1:])
        todas = set(oficial)
    return bool(paterno and paterno <= set(mias) and nombres & set(mias) and set(mias) <= todas)


def _palabras(texto: str) -> list[str]:
    # Sin tildes (y Ñ como N), para no fallar por cómo se escribió
    plano = unicodedata.normalize("NFD", texto.upper())
    plano = "".join(c for c in plano if not unicodedata.combining(c))
    return plano.replace("-", " ").replace(",", " ").split()
