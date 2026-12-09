"""
Firma App - backend.

Dos formas de firmar un PDF:

1. Con certificado digital real (.p12 / .pfx) que sube quien firma.
   La validez viene del certificado (entidad certificadora acreditada).
2. Firma simple NO acreditada, para firmantes registrados por el
   administrador (variable FIRMANTES). Cada firmante tiene su propia clave,
   y su nombre queda fijo: nadie puede firmar a nombre de otra persona.
   El QR indica el tipo de firma: "FIRMA ELECTRONICA SIMPLE".

Reglas de seguridad que cumple este archivo:
- El certificado y su contraseña solo viven en memoria durante la firma.
  Nunca se escriben en disco, en base de datos ni en logs.
- No se crean archivos temporales: todo se procesa en memoria (BytesIO).
- Se limita el tamaño de los archivos y se valida que el PDF sea un PDF.
- Todas las rutas (salvo /salud) piden una clave de acceso.
"""

import hashlib
import io
import json
import os
import re
import secrets
import time
import unicodedata
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote
from zoneinfo import ZoneInfo

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
import qrcode
from PIL import Image, ImageDraw, ImageFont
from pyhanko.pdf_utils import content, layout
from pyhanko.pdf_utils.font.opentype import GlyphAccumulatorFactory
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields, signers
from pyhanko.stamp.static import StaticStampStyle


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

# Clave general (administrador): solo permite firmar subiendo un certificado.
CLAVE_ACCESO = os.environ.get("CLAVE_ACCESO", "")
if len(CLAVE_ACCESO) < 8:
    raise RuntimeError(
        "Falta la variable CLAVE_ACCESO (mínimo 8 caracteres). "
        "Defínela en backend/.env o en el panel de Render."
    )


def _cargar_firmantes() -> list[dict]:
    """FIRMANTES es una lista JSON: [{"nombre", "identificacion", "clave_sha256", "lugar"}].
    Se guarda solo el hash (huella) de cada clave, nunca la clave."""
    crudo = os.environ.get("FIRMANTES", "").strip()
    if not crudo:
        return []
    try:
        lista = json.loads(crudo)
        return [
            {
                "nombre": str(f["nombre"]).strip().upper(),
                "identificacion": str(f["identificacion"]).strip(),
                "clave_sha256": str(f["clave_sha256"]).strip().lower(),
                "lugar": str(f.get("lugar", "")).strip(),
            }
            for f in lista
        ]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError("La variable FIRMANTES no tiene un formato JSON válido.")


FIRMANTES = _cargar_firmantes()

ORIGENES_PERMITIDOS = [
    o.strip()
    for o in os.environ.get("ORIGENES_PERMITIDOS", "http://localhost:3000").split(",")
    if o.strip()
]
MOSTRAR_DOCS = os.environ.get("MOSTRAR_DOCS", "0") == "1"

MAX_PDF_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_CERT_BYTES = 100 * 1024  # 100 KB (un .p12 normal pesa 3-10 KB)
ZONA_HORARIA = ZoneInfo("America/Guayaquil")

# Marca que llevan los certificados de firma simple creados por esta app
MARCA_FIRMA_SIMPLE = "Firma App - firma simple NO acreditada"

# Límite de intentos fallidos de clave por IP (protección contra adivinar)
MAX_FALLOS = 5
VENTANA_FALLOS_SEG = 10 * 60


# ---------------------------------------------------------------------------
# Aplicación
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Firma App",
    version="2.0.0",
    docs_url="/docs" if MOSTRAR_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if MOSTRAR_DOCS else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGENES_PERMITIDOS,
    allow_methods=["GET", "POST"],
    allow_headers=["X-Clave-Acceso"],
    expose_headers=["Content-Disposition", "X-Firmante", "X-Tipo-Firma"],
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


def verificar_acceso(request: Request, clave: str | None) -> dict | None:
    """Devuelve el firmante registrado dueño de la clave, o None si es la clave
    general del administrador. Si la clave es incorrecta, lanza un error 401."""
    ip = _ip_cliente(request)
    ahora = time.monotonic()
    fallos = _fallos_por_ip[ip]
    while fallos and ahora - fallos[0] > VENTANA_FALLOS_SEG:
        fallos.popleft()
    if len(fallos) >= MAX_FALLOS:
        raise HTTPException(429, "Demasiados intentos. Espera 10 minutos.")

    if clave:
        if secrets.compare_digest(clave.encode("utf-8"), CLAVE_ACCESO.encode("utf-8")):
            fallos.clear()
            return None
        huella = hashlib.sha256(clave.encode("utf-8")).hexdigest()
        for firmante in FIRMANTES:
            if secrets.compare_digest(huella, firmante["clave_sha256"]):
                fallos.clear()
                return firmante

    fallos.append(ahora)
    raise HTTPException(401, "Clave de acceso incorrecta.")


# ---------------------------------------------------------------------------
# Sello visual propio de la app (con QR de contenido verdadero)
# ---------------------------------------------------------------------------

# Medidas del sello en puntos (72 puntos = 1 pulgada). El tamaño "pequeno" es
# 110 x 36, el formato común de los sellos con QR; los otros lo agrandan igual.
ANCHO_BASE, ALTO_BASE = 110.0, 36.0
ESCALAS_SELLO = {"pequeno": 1.0, "mediano": 1.4, "grande": 1.9}
ANCHOS_SELLO = {k: round(ANCHO_BASE * v, 2) for k, v in ESCALAS_SELLO.items()}
PROPORCION_SELLO = ANCHO_BASE / ALTO_BASE  # ancho / alto
PX_POR_PUNTO = 12  # resolución de la imagen del sello (nítida al imprimir)

CARPETA_FUENTES = Path(__file__).with_name("fuentes")
FUENTE_NORMAL = CARPETA_FUENTES / "CourierPrime-Regular.ttf"
FUENTE_NEGRITA = CARPETA_FUENTES / "CourierPrime-Bold.ttf"

# Posición de cada línea (en puntos, sobre el sello de 110 x 36):
# x donde empieza el texto, y de la línea base (desde abajo) y tamaño de letra
X_TEXTO = 36.67
TAM_PEQUENO, TAM_NOMBRE = 3.25, 6.25
Y_LINEA_1, Y_LINEA_2 = 24.21, 19.93  # textos pequeños
Y_NOMBRE_1, Y_NOMBRE_2 = 14.51, 9.57  # nombre en negrita (dos líneas)


def _partir_nombre(nombre: str) -> list[str]:
    """Divide el nombre en dos líneas lo más parejas posible
    (por ejemplo: "MARIO AGUSTÍN" / "SOLIS INGA")."""
    palabras = nombre.split()
    if len(palabras) <= 1:
        return [nombre]
    mejor = None
    for i in range(1, len(palabras)):
        a, b = " ".join(palabras[:i]), " ".join(palabras[i:])
        if mejor is None or max(len(a), len(b)) < max(len(mejor[0]), len(mejor[1])):
            mejor = (a, b)
    return list(mejor)


def _imagen_sello(contenido_qr: str, titulo: str, firmante: str, detalle: str) -> Image.Image:
    """Dibuja el sello de 110 x 36 puntos: QR de 36 x 36 a la izquierda y, a la
    derecha, lugar y fecha, el título y el nombre en negrita en dos líneas.
    Fondo transparente. El PDF lo escala al tamaño elegido."""
    k = PX_POR_PUNTO
    ancho, alto = int(ANCHO_BASE * k), int(ALTO_BASE * k)
    imagen = Image.new("LA", (ancho, alto), (255, 0))
    dibujo = ImageDraw.Draw(imagen)

    # QR (36 x 36 puntos, sin margen, como los sellos comunes)
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=0)
    qr.add_data(contenido_qr)
    qr.make()
    img_qr = qr.make_image().convert("L").resize((alto, alto), Image.NEAREST)
    imagen.paste(Image.merge("LA", (img_qr, Image.new("L", img_qr.size, 255))), (0, 0))

    # Texto: si una línea no cabe, se achica todo un poco
    ancho_disponible = (ANCHO_BASE - X_TEXTO - 0.5) * k
    lineas_nombre = _partir_nombre(firmante)
    factor = 1.0
    while factor > 0.5:
        f_peq = ImageFont.truetype(str(FUENTE_NORMAL), max(1, round(TAM_PEQUENO * factor * k)))
        f_nom = ImageFont.truetype(str(FUENTE_NEGRITA), max(1, round(TAM_NOMBRE * factor * k)))
        anchos = [dibujo.textlength(detalle, font=f_peq), dibujo.textlength(titulo, font=f_peq)]
        anchos += [dibujo.textlength(t, font=f_nom) for t in lineas_nombre]
        if max(anchos) <= ancho_disponible:
            break
        factor -= 0.05

    def escribir(texto: str, y_pt: float, fuente) -> None:
        dibujo.text((X_TEXTO * k, (ALTO_BASE - y_pt) * k), texto, font=fuente,
                    fill=(0, 255), anchor="ls")  # anchor "ls": izquierda, línea base

    escribir(detalle, Y_LINEA_1, f_peq)
    escribir(titulo, Y_LINEA_2, f_peq)
    escribir(lineas_nombre[0], Y_NOMBRE_1, f_nom)
    if len(lineas_nombre) > 1:
        escribir(lineas_nombre[1], Y_NOMBRE_2, f_nom)
    return imagen


class SelloVectorial(content.PdfContent):
    """El mismo sello, pero dentro del PDF como texto real (con la fuente
    incrustada) y el QR como cuadritos vectoriales: así se ve negro intenso y
    nítido con cualquier zoom, igual que los sellos de FirmaEC.
    (La imagen de _imagen_sello solo se usa para la vista previa.)"""

    def __init__(self, contenido_qr: str, titulo: str, firmante: str, detalle: str):
        super().__init__(box=layout.BoxConstraints(width=ANCHO_BASE, height=ALTO_BASE))
        self.datos = (contenido_qr, titulo, firmante, detalle)

    def render(self) -> bytes:
        contenido_qr, titulo, firmante, detalle = self.datos
        ops = [b"q 0 g"]  # color negro puro

        # QR de 36 x 36 puntos: un cuadradito por módulo
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=0)
        qr.add_data(contenido_qr)
        qr.make()
        matriz = qr.get_matrix()
        lado = ALTO_BASE / len(matriz)
        for fila, valores in enumerate(matriz):
            y = ALTO_BASE - (fila + 1) * lado
            col = 0
            while col < len(valores):  # juntar módulos negros seguidos en un rectángulo
                if valores[col]:
                    inicio = col
                    while col < len(valores) and valores[col]:
                        col += 1
                    ops.append(b"%.4f %.4f %.4f %.4f re" % (inicio * lado, y, (col - inicio) * lado, lado))
                else:
                    col += 1
        ops.append(b"f")

        # Texto con las fuentes incrustadas
        normal = GlyphAccumulatorFactory(str(FUENTE_NORMAL)).create_font_engine(self.writer)
        negrita = GlyphAccumulatorFactory(str(FUENTE_NEGRITA)).create_font_engine(self.writer)
        self.set_resource(content.ResourceType.FONT, pdf_name("/F1"), normal.as_resource())
        self.set_resource(content.ResourceType.FONT, pdf_name("/F2"), negrita.as_resource())

        lineas_nombre = _partir_nombre(firmante)
        lineas = [(normal, "/F1", TAM_PEQUENO, Y_LINEA_1, detalle),
                  (normal, "/F1", TAM_PEQUENO, Y_LINEA_2, titulo),
                  (negrita, "/F2", TAM_NOMBRE, Y_NOMBRE_1, lineas_nombre[0])]
        if len(lineas_nombre) > 1:
            lineas.append((negrita, "/F2", TAM_NOMBRE, Y_NOMBRE_2, lineas_nombre[1]))

        # Si una línea no cabe, se achica todo el texto un poco
        disponible = ANCHO_BASE - X_TEXTO - 0.5
        mas_ancho = max(motor.shape(t).x_advance * tam for motor, _, tam, _, t in lineas)
        factor = min(1.0, disponible / mas_ancho) if mas_ancho else 1.0

        for motor, nombre, tam, y, texto in lineas:
            motor.font_size = tam * factor  # el motor separa las letras según este tamaño
            ops.append(b"BT %s %.3f Tf 1 0 0 1 %.2f %.2f Tm %s ET" % (
                nombre.encode(), tam * factor, X_TEXTO, y, motor.shape(texto).graphics_ops))
        ops.append(b"Q")
        return b"\n".join(ops)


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


def _sin_tildes(texto: str) -> str:
    return unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode("ascii")


def _descarga(nombre_archivo: str) -> str:
    """Cabecera Content-Disposition que funciona con tildes, ñ y cualquier letra."""
    ascii_ = re.sub(r"[^\w.\- ]", "_", _sin_tildes(nombre_archivo)) or "archivo"
    return f"attachment; filename=\"{ascii_}\"; filename*=UTF-8''{quote(nombre_archivo)}"


def _texto_seguro(texto: str, maximo: int) -> str:
    """Quita saltos de línea y caracteres de control, y recorta el largo."""
    limpio = re.sub(r"[\x00-\x1f\x7f]", " ", texto or "").strip()
    return re.sub(r"\s+", " ", limpio)[:maximo]


def _nombre_firmante(firmador: signers.SimpleSigner) -> str:
    sujeto = firmador.signing_cert.subject.native
    return sujeto.get("common_name") or firmador.signing_cert.subject.human_friendly


def _es_firma_simple(firmador: signers.SimpleSigner) -> bool:
    """True si el certificado NO viene de una entidad certificadora: es
    autofirmado o fue creado por esta app. En ese caso el sello lo dice
    claramente, para que nadie lo confunda con una firma acreditada."""
    cert = firmador.signing_cert
    organizacion = str(cert.subject.native.get("organization_name") or "")
    return cert.self_signed in ("yes", "maybe") or MARCA_FIRMA_SIMPLE in organizacion


def _caja_sello(
    writer: IncrementalPdfFileWriter,
    indice_pagina: int,
    posicion: str,
    ancho: float,
    x: float | None = None,
    y: float | None = None,
):
    """Rectángulo del sello en la página. Si llegan x, y (esquina inferior
    izquierda, elegida con el mouse) se usan; si no, se usa la posición fija.
    Siempre se mantiene dentro de la página."""
    page_ref = writer.find_page_for_modification(indice_pagina)[0]
    pagina = page_ref.get_object()
    try:
        x0, y0, x1, y1 = [float(v) for v in pagina["/MediaBox"]]
    except KeyError:
        x0, y0, x1, y1 = 0.0, 0.0, 612.0, 792.0  # tamaño carta por defecto
    alto = ancho / PROPORCION_SELLO

    if x is not None and y is not None:
        izq, abajo = x, y
    else:
        izq = x1 - MARGEN - ancho if "derecha" in posicion else x0 + MARGEN
        abajo = y0 + MARGEN if "inferior" in posicion else y1 - MARGEN - alto
    izq = min(max(izq, x0), x1 - ancho)
    abajo = min(max(abajo, y0), y1 - alto)
    return (round(izq, 2), round(abajo, 2), round(izq + ancho, 2), round(abajo + alto, 2))


# ---------------------------------------------------------------------------
# Certificados
# ---------------------------------------------------------------------------

def _cargar_certificado(certificado: bytes, contrasena: str) -> signers.SimpleSigner:
    try:
        return signers.SimpleSigner.load_pkcs12_data(
            certificado, other_certs=[], passphrase=contrasena.encode("utf-8")
        )
    except ValueError:
        raise HTTPException(
            400, "No se pudo abrir el certificado. Revisa el archivo y la contraseña."
        )


def _firmador_simple(nombre: str, identificacion: str) -> signers.SimpleSigner:
    """Crea en memoria un certificado autofirmado para un firmante registrado.
    Dura solo esta firma: no se guarda ni se entrega a nadie."""
    clave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sujeto = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, nombre),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, identificacion),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, MARCA_FIRMA_SIMPLE),
    ])
    ahora = datetime.now(ZONA_HORARIA)
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujeto)
        .issuer_name(sujeto)
        .public_key(clave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora - timedelta(minutes=5))
        .not_valid_after(ahora + timedelta(days=1))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(clave, hashes.SHA256())
    )
    clave_temporal = secrets.token_urlsafe(16).encode("ascii")
    p12 = pkcs12.serialize_key_and_certificates(
        name=None, key=clave, cert=cert, cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(clave_temporal),
    )
    return signers.SimpleSigner.load_pkcs12_data(p12, other_certs=[], passphrase=clave_temporal)


# ---------------------------------------------------------------------------
# Firma
# ---------------------------------------------------------------------------

def firmar_pdf(
    pdf: bytes,
    nombre_documento: str,
    pagina: int,
    posicion: str,
    lugar: str,
    razon: str,
    certificado: bytes | None = None,
    contrasena: str = "",
    firmante_registrado: dict | None = None,
    ancho: float = ANCHOS_SELLO["pequeno"],
    x: float | None = None,
    y: float | None = None,
) -> tuple[bytes, str, bool]:
    """Firma el PDF en memoria y devuelve
    (pdf_firmado, nombre_del_firmante, es_firma_simple)."""

    # 1) Elegir con qué se firma: el certificado subido o la firma simple
    if certificado:
        firmador = _cargar_certificado(certificado, contrasena)
    elif firmante_registrado:
        firmador = _firmador_simple(
            firmante_registrado["nombre"], firmante_registrado["identificacion"]
        )
    else:
        raise HTTPException(400, "Sube tu certificado digital (.p12 o .pfx).")

    # 2) Comprobar que el certificado esté vigente
    ahora = datetime.now(ZONA_HORARIA)
    vigencia = firmador.signing_cert["tbs_certificate"]["validity"]
    if not (vigencia["not_before"].native <= ahora <= vigencia["not_after"].native):
        raise HTTPException(400, "El certificado está vencido o todavía no es válido.")

    firmante = _nombre_firmante(firmador)
    simple = _es_firma_simple(firmador)
    identificacion = firmador.signing_cert.subject.native.get("serial_number") or ""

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
    fecha_corta = ahora.strftime("%Y-%m-%d %H:%M")
    detalle = f"{lugar}, {fecha_corta}" if lugar else f"Fecha: {fecha_corta}"
    if simple:
        titulo = "Firmado electrónicamente por:"
        tipo = "TIPO: FIRMA ELECTRONICA"
    else:
        titulo = "Firmado digitalmente por:"
        tipo = "TIPO: FIRMA CON CERTIFICADO DIGITAL"

    lineas_qr = [f"FIRMADO POR: {firmante}"]
    if identificacion:
        lineas_qr.append(f"ID: {identificacion}")
    if razon:
        lineas_qr.append(f"RAZON: {razon}")
    if lugar:
        lineas_qr.append(f"LUGAR: {lugar}")
    lineas_qr += [
        f"FECHA: {ahora.isoformat(timespec='seconds')}",
        f"DOC: {nombre_documento[:40]}",
        tipo,
        "Firma App",
    ]
    # Sin tildes ni ñ en el QR: así lo lee cualquier celular o lector
    contenido_qr = _sin_tildes("\n".join(lineas_qr))

    nombre_campo = f"Firma-{uuid.uuid4().hex[:8]}"
    fields.append_signature_field(
        writer,
        sig_field_spec=fields.SigFieldSpec(
            sig_field_name=nombre_campo,
            on_page=indice,
            box=_caja_sello(writer, indice, posicion, ancho, x, y),
        ),
    )

    # 5) Firmar
    metadatos = signers.PdfSignatureMetadata(
        field_name=nombre_campo,
        md_algorithm="sha256",
        name=firmante,
        location=lugar or None,
        reason=razon or None,
    )
    estilo = StaticStampStyle(
        background=SelloVectorial(contenido_qr, titulo, firmante, detalle),
        background_layout=layout.SimpleBoxLayoutRule(
            x_align=layout.AxisAlignment.ALIGN_MIN,
            y_align=layout.AxisAlignment.ALIGN_MID,
            margins=layout.Margins.uniform(0),
            inner_content_scaling=layout.InnerScaling.STRETCH_TO_FIT,
        ),
        background_opacity=1.0,
        border_width=0,
    )
    pdf_signer = signers.PdfSigner(metadatos, signer=firmador, stamp_style=estilo)
    salida = io.BytesIO()
    pdf_signer.sign_pdf(writer, output=salida)
    return salida.getvalue(), firmante, simple


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------

@app.get("/salud")
def salud():
    return {"estado": "ok"}


@app.post("/verificar-acceso")
def verificar(request: Request, x_clave_acceso: str | None = Header(default=None)):
    firmante = verificar_acceso(request, x_clave_acceso)
    datos = None
    if firmante:
        datos = {
            "nombre": firmante["nombre"],
            "identificacion": firmante["identificacion"],
            "lugar": firmante["lugar"],
        }
    return {"acceso": True, "firmante": datos}


@app.post("/vista-sello")
def vista_sello(
    request: Request,
    lugar: str = Form(""),
    x_clave_acceso: str | None = Header(default=None),
):
    """Imagen PNG del sello tal como saldrá (con un QR de muestra), para la
    vista previa donde se arrastra la firma."""
    firmante = verificar_acceso(request, x_clave_acceso)
    lugar = _texto_seguro(lugar, 60)
    fecha = datetime.now(ZONA_HORARIA).strftime("%Y-%m-%d %H:%M")
    if firmante:
        titulo, nombre = "Firmado electrónicamente por:", firmante["nombre"]
    else:
        titulo, nombre = "Firmado digitalmente por:", "NOMBRE DEL CERTIFICADO"
    imagen = _imagen_sello(
        "Vista previa - Firma App", titulo, nombre,
        f"{lugar}, {fecha}" if lugar else f"Fecha: {fecha}",
    )
    salida = io.BytesIO()
    imagen.save(salida, format="PNG", optimize=True)
    return Response(content=salida.getvalue(), media_type="image/png",
                    headers={"Cache-Control": "no-store"})


@app.post("/firmar")
async def firmar(
    request: Request,
    pdf: UploadFile = File(...),
    certificado: UploadFile | None = File(None),
    contrasena: str = Form(""),
    pagina: int = Form(0),
    posicion: str = Form("inferior-derecha"),
    lugar: str = Form(""),
    razon: str = Form(""),
    tamano: str = Form("pequeno"),
    x: float | None = Form(None),
    y: float | None = Form(None),
    x_clave_acceso: str | None = Header(default=None),
):
    firmante_registrado = verificar_acceso(request, x_clave_acceso)
    lugar = _texto_seguro(lugar, 60)
    razon = _texto_seguro(razon, 80)

    if posicion not in POSICIONES:
        raise HTTPException(400, "Posición del sello no válida.")
    if tamano not in ANCHOS_SELLO:
        raise HTTPException(400, "Tamaño del sello no válido.")

    datos_pdf = await _leer_limitado(pdf, MAX_PDF_BYTES, "PDF")
    if b"%PDF-" not in datos_pdf[:1024]:
        raise HTTPException(400, "El archivo no es un PDF.")

    datos_cert = None
    if certificado is not None and certificado.filename:
        datos_cert = await _leer_limitado(certificado, MAX_CERT_BYTES, "certificado")
    nombre_doc = _nombre_seguro(pdf.filename)

    try:
        pdf_firmado, firmante, simple = await run_in_threadpool(
            firmar_pdf, datos_pdf, nombre_doc, pagina, posicion, lugar, razon,
            datos_cert, contrasena, firmante_registrado, ANCHOS_SELLO[tamano], x, y,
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
            "Content-Disposition": _descarga(nombre_salida),
            "X-Firmante": quote(firmante),
            "X-Tipo-Firma": "simple" if simple else "certificado",
            "Cache-Control": "no-store",
        },
    )
