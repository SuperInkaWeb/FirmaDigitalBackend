import json
import os
import urllib.request

API_SESIONES = "https://verification.didit.me/v3/session/"


def crear_sesion(vendor_data: str) -> dict:
    cuerpo = json.dumps({
        "workflow_id": os.environ["DIDIT_WORKFLOW_ID"],
        "vendor_data": vendor_data,
    }).encode("utf-8")
    pedido = urllib.request.Request(
        API_SESIONES, data=cuerpo, method="POST",
        headers={"x-api-key": os.environ["DIDIT_API_KEY"], "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(pedido, timeout=30) as respuesta:
        return json.load(respuesta)


def consultar_decision(session_id: str) -> dict:
    pedido = urllib.request.Request(
        f"{API_SESIONES}{session_id}/decision/",
        headers={"x-api-key": os.environ["DIDIT_API_KEY"]},
    )
    with urllib.request.urlopen(pedido, timeout=30) as respuesta:
        return json.load(respuesta)
