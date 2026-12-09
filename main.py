"""
Firma App - backend.

Aplica la firma digital de un certificado real (.p12 / .pfx) que sube la
persona que firma. La validez viene del certificado, no de esta app.

Reglas de seguridad que cumple este archivo:
- El certificado y su contraseña solo viven en memoria durante la firma.
  Nunca se escriben en disco, en base de datos ni en logs.
- No se crean archivos temporales: todo se procesa en memoria (BytesIO).
- Se limita el tamaño de los archivos y se valida que el PDF sea un PDF.
- Todas las rutas (salvo /salud) piden una clave de acceso.
"""

import io
import os
import re
import secrets
import time
import uuid
from urllib.parse import quote
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from pyhanko.pdf_utils import layout
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields, signers
from pyhanko.stamp.qr import QRStamp, QRStampStyle
from pyhanko.stamp.text import TextStamp


# ---------------------------------------------------------------------------
# Configuración (se lee de variables de entorno o del archivo .env)
# ---------------------------------------------------------------------------

def _cargar_env(ruta: Path) -> None:
    """Lee un archivo .env simple (CLAVE=valor) sin librerías extra."""
    if not ruta.exists():
        return
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        nombre, valor = linea.split("=", 1)
        os.environ.setdefault(nombre.strip(), valor.strip())


_cargar_env(Path(__file__).with_name(".env"))

CLAVE_ACCESO = os.environ.get("CLAVE_ACCESO", "")
if len(CLAVE_ACCESO) < 8:
    raise RuntimeError(
        "Falta la variable CLAVE_ACCESO (mínimo 8 caracteres). "
        "Defínela en backend/.env o en el panel de Render."
    )

ORIGENES_PERMITIDOS = [
    o.strip()
    for o in os.environ.get("ORIGENES_PERMITIDOS", "http://localhost:3000").split(",")
    if o.strip()
]
MOSTRAR_DOCS = os.environ.get("MOSTRAR_DOCS", "0") == "1"

MAX_PDF_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_CERT_BYTES = 100 * 1024  # 100 KB (un .p12 normal pesa 3-10 KB)
ZONA_HORARIA = ZoneInfo("America/Guayaquil")

# Límite de intentos fallidos de clave por IP (protección contra adivinar)
MAX_FALLOS = 5
VENTANA_FALLOS_SEG = 10 * 60


# ---------------------------------------------------------------------------
# Aplicación
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Firma App",
    version="1.0.0",
    docs_url="/docs" if MOSTRAR_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if MOSTRAR_DOCS else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGENES_PERMITIDOS,
    allow_methods=["GET", "POST"],
    allow_headers=["X-Clave-Acceso"],
    expose_headers=["Content-Disposition", "X-Firmante"],
)


@app.exception_handler(RequestValidationError)
async def _error_validacion(request: Request, exc: RequestValidationError):
    # Respuesta genérica: así nunca se devuelve (ni se registra) lo que se envió,
    # por ejemplo una contraseña.
    return JSONResponse(
        status_code=422,
        content={"detail": "Faltan datos o tienen un formato inválido."},
    )


# ---------------------------------------------------------------------------
# Control de acceso
# ---------------------------------------------------------------------------

_fallos_por_ip: dict[str, deque] = defaultdict(deque)


def _ip_cliente(request: Request) -> str:
    # Render pone la IP real del cliente en X-Forwarded-For
    reenviada = request.headers.get("x-forwarded-for", "")
    if reenviada:
        return reenviada.split(",")[0].strip()
    return request.client.host if request.client else "desconocida"


def verificar_acceso(request: Request, clave: str | None) -> None:
    ip = _ip_cliente(request)
    ahora = time.monotonic()
    fallos = _fallos_por_ip[ip]
    while fallos and ahora - fallos[0] > VENTANA_FALLOS_SEG:
        fallos.popleft()
    if len(fallos) >= MAX_FALLOS:
        raise HTTPException(429, "Demasiados intentos. Espera 10 minutos.")

    if not clave or not secrets.compare_digest(
        clave.encode("utf-8"), CLAVE_ACCESO.encode("utf-8")
    ):
        fallos.append(ahora)
        raise HTTPException(401, "Clave de acceso incorrecta.")
    fallos.clear()


# ---------------------------------------------------------------------------
# Sello visual propio de la app (con QR de contenido verdadero)
# ---------------------------------------------------------------------------

class _SelloQR(QRStamp):
    """Igual al sello QR de pyHanko, pero sin convertir el QR en un enlace web
    (nuestro QR contiene texto, no una URL)."""

    def apply(self, dest_page, x, y, **kwargs):
        return TextStamp.apply(self, dest_page, x, y, **kwargs)


class _EstiloSello(QRStampStyle):
    def create_stamp(self, writer, box, text_params):
        contenido_qr = text_params.pop("url")
        return _SelloQR(
            writer, style=self, url=contenido_qr, text_params=text_params, box=box
        )


ESTILO_SELLO = _EstiloSello(
    stamp_text=(
        "Firmado digitalmente por:\n"
        "%(firmante)s\n"
        "Fecha: %(fecha)s\n"
        "Firma App - uso interno"
    ),
    border_width=1,
    innsep=4,
    inner_content_layout=layout.SimpleBoxLayoutRule(
        x_align=layout.AxisAlignment.ALIGN_MIN,
        y_align=layout.AxisAlignment.ALIGN_MID,
        inner_content_scaling=layout.InnerScaling.SHRINK_TO_FIT,
    ),
)

ANCHO_SELLO = 230
ALTO_SELLO = 70
MARGEN = 36
POSICIONES = {
    "inferior-derecha", "inferior-izquierda", "superior-derecha", "superior-izquierda",
}


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

async def _leer_limitado(archivo: UploadFile, maximo: int, nombre: str) -> bytes:
    datos = await archivo.read(maximo + 1)
    if len(datos) > maximo:
        raise HTTPException(413, f"El {nombre} supera el tamaño máximo permitido.")
    if not datos:
        raise HTTPException(400, f"El {nombre} está vacío.")
    return datos


def _nombre_seguro(nombre: str | None) -> str:
    base = Path(nombre or "documento.pdf").name
    base = re.sub(r"[^\w.\- ]", "_", base)[:120]
    return base or "documento.pdf"


def _nombre_firmante(firmador: signers.SimpleSigner) -> str:
    sujeto = firmador.signing_cert.subject.native
    return sujeto.get("common_name") or firmador.signing_cert.subject.human_friendly


def _caja_sello(writer: IncrementalPdfFileWriter, indice_pagina: int, posicion: str):
    page_ref = writer.find_page_for_modification(indice_pagina)[0]
    pagina = page_ref.get_object()
    try:
        x0, y0, x1, y1 = [float(v) for v in pagina["/MediaBox"]]
    except KeyError:
        x0, y0, x1, y1 = 0.0, 0.0, 612.0, 792.0  # tamaño carta por defecto

    if "derecha" in posicion:
        izq = x1 - MARGEN - ANCHO_SELLO
    else:
        izq = x0 + MARGEN
    if "inferior" in posicion:
        abajo = y0 + MARGEN
    else:
        abajo = y1 - MARGEN - ALTO_SELLO
    return (int(izq), int(abajo), int(izq + ANCHO_SELLO), int(abajo + ALTO_SELLO))


# ---------------------------------------------------------------------------
# Firma
# ---------------------------------------------------------------------------

def firmar_pdf(
    pdf: bytes,
    certificado: bytes,
    contrasena: str,
    nombre_documento: str,
    pagina: int,
    posicion: str,
) -> tuple[bytes, str]:
    """Firma el PDF en memoria y devuelve (pdf_firmado, nombre_del_firmante)."""

    # 1) Cargar el certificado (solo en memoria)
    try:
        firmador = signers.SimpleSigner.load_pkcs12_data(
            certificado, other_certs=[], passphrase=contrasena.encode("utf-8")
        )
    except ValueError:
        raise HTTPException(
            400, "No se pudo abrir el certificado. Revisa el archivo y la contraseña."
        )

    # 2) Comprobar que el certificado esté vigente
    ahora = datetime.now(ZONA_HORARIA)
    vigencia = firmador.signing_cert["tbs_certificate"]["validity"]
    if not (vigencia["not_before"].native <= ahora <= vigencia["not_after"].native):
        raise HTTPException(400, "El certificado está vencido o todavía no es válido.")

    firmante = _nombre_firmante(firmador)

    # 3) Abrir el PDF
    try:
        writer = IncrementalPdfFileWriter(io.BytesIO(pdf), strict=False)
    except Exception:
        raise HTTPException(400, "El archivo no es un PDF válido o está dañado.")
    if writer.prev.encrypted:
        raise HTTPException(400, "El PDF está protegido con contraseña. Quita la protección primero.")

    total_paginas = int(writer.root["/Pages"]["/Count"])
    if pagina == 0:
        indice = total_paginas - 1  # 0 = última página
    elif 1 <= pagina <= total_paginas:
        indice = pagina - 1
    else:
        raise HTTPException(400, f"El PDF tiene {total_paginas} página(s); elige una página válida.")

    # 4) Preparar el sello visual y el QR (contenido verdadero)
    fecha = ahora.strftime("%Y-%m-%d %H:%M:%S (GMT-5)")
    contenido_qr = (
        f"Firmado digitalmente por: {firmante}\n"
        f"Fecha: {fecha}\n"
        f"Documento: {nombre_documento}\n"
        "Sello generado por Firma App (uso interno). "
        "La validez la da la firma digital del certificado."
    )
    nombre_campo = f"Firma-{uuid.uuid4().hex[:8]}"
    fields.append_signature_field(
        writer,
        sig_field_spec=fields.SigFieldSpec(
            sig_field_name=nombre_campo,
            on_page=indice,
            box=_caja_sello(writer, indice, posicion),
        ),
    )

    # 5) Firmar
    metadatos = signers.PdfSignatureMetadata(
        field_name=nombre_campo,
        md_algorithm="sha256",
        name=firmante,
    )
    pdf_signer = signers.PdfSigner(metadatos, signer=firmador, stamp_style=ESTILO_SELLO)
    salida = io.BytesIO()
    pdf_signer.sign_pdf(
        writer,
        output=salida,
        appearance_text_params={
            "url": contenido_qr,
            "firmante": firmante,
            "fecha": fecha,
        },
    )
    return salida.getvalue(), firmante


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------

@app.get("/salud")
def salud():
    return {"estado": "ok"}


@app.post("/verificar-acceso")
def verificar(request: Request, x_clave_acceso: str | None = Header(default=None)):
    verificar_acceso(request, x_clave_acceso)
    return {"acceso": True}


@app.post("/firmar")
async def firmar(
    request: Request,
    pdf: UploadFile = File(...),
    certificado: UploadFile = File(...),
    contrasena: str = Form(...),
    pagina: int = Form(0),
    posicion: str = Form("inferior-derecha"),
    x_clave_acceso: str | None = Header(default=None),
):
    verificar_acceso(request, x_clave_acceso)

    if posicion not in POSICIONES:
        raise HTTPException(400, "Posición del sello no válida.")

    datos_pdf = await _leer_limitado(pdf, MAX_PDF_BYTES, "PDF")
    if b"%PDF-" not in datos_pdf[:1024]:
        raise HTTPException(400, "El archivo no es un PDF.")

    datos_cert = await _leer_limitado(certificado, MAX_CERT_BYTES, "certificado")
    nombre_doc = _nombre_seguro(pdf.filename)

    try:
        pdf_firmado, firmante = await run_in_threadpool(
            firmar_pdf, datos_pdf, datos_cert, contrasena, nombre_doc, pagina, posicion
        )
    except HTTPException:
        raise
    except Exception:
        # Mensaje genérico: no se muestra el detalle para no filtrar datos
        raise HTTPException(500, "No se pudo firmar el documento.")
    finally:
        # Soltar las referencias al certificado y la clave cuanto antes
        del datos_cert, contrasena

    nombre_salida = Path(nombre_doc).stem + "_firmado.pdf"
    return Response(
        content=pdf_firmado,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{nombre_salida}"',
            "X-Firmante": quote(firmante),
            "Cache-Control": "no-store",
        },
    )
