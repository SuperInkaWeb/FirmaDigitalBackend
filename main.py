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
from pyhanko.pdf_utils.images import pil_image
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.diff_analysis.policy_api import ModificationLevel
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.stamp.static import StaticStampStyle

import cuentas
import firma_manuscrita
import registro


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
# Dirección pública del frontend: el QR apunta a URL_PUBLICA/verificar/<código>
URL_PUBLICA = os.environ.get("URL_PUBLICA", "https://firma-digital-app.vercel.app").rstrip("/")

MAX_PDF_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_CERT_BYTES = 100 * 1024  # 100 KB (un .p12 normal pesa 3-10 KB)
MAX_FIRMA_BYTES = 8 * 1024 * 1024  # 8 MB (una foto de celular)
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
    allow_headers=["X-Clave-Acceso", "Authorization", "X-Enlace"],
    expose_headers=["Content-Disposition", "X-Firmante", "X-Tipo-Firma", "X-Codigo-Verificacion"],
)


@app.exception_handler(RequestValidationError)
async def _error_validacion(request: Request, exc: RequestValidationError):
    # Respuesta genérica: así nunca se devuelve (ni se registra) lo que se envió,
    # por ejemplo una contraseña.
    return JSONResponse(
        status_code=422,
        content={"detail": "Faltan datos o tienen un formato inválido."},
    )


app.include_router(cuentas.rutas)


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
    if cuentas.activas():
        raise HTTPException(401, "Inicia sesión con tu cuenta.")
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


def identificar(request: Request, clave: str | None, autorizacion: str | None) -> dict | None:
    """Como verificar_acceso, pero también acepta una sesión de Auth0."""
    if not autorizacion:
        return verificar_acceso(request, clave)
    cuenta = cuentas.cuenta_actual(autorizacion)
    if not cuenta["dni"]:
        raise HTTPException(403, "Primero registra tu nombre y DNI.")
    cuentas.exigir_verificacion(cuenta)
    return {"nombre": cuenta["nombre"], "identificacion": cuenta["dni"], "correo": cuenta["correo"]}


# Las rutas públicas de verificación no piden clave, pero tienen un límite
# de consultas por IP para que nadie sature el servidor.
MAX_CONSULTAS = 40
_consultas_por_ip: dict[str, deque] = defaultdict(deque)


def limitar_consultas(request: Request) -> None:
    ip = _ip_cliente(request)
    ahora = time.monotonic()
    consultas = _consultas_por_ip[ip]
    while consultas and ahora - consultas[0] > VENTANA_FALLOS_SEG:
        consultas.popleft()
    if len(consultas) >= MAX_CONSULTAS:
        raise HTTPException(429, "Demasiadas consultas. Espera unos minutos.")
    consultas.append(ahora)


# ---------------------------------------------------------------------------
# Sello visual propio de la app (con QR de contenido verdadero)
# ---------------------------------------------------------------------------

# Medidas del sello en puntos (72 puntos = 1 pulgada). El tamaño "pequeno" es
# 110 x 36, el formato común de los sellos con QR; los otros lo agrandan igual.
ANCHO_BASE, ALTO_BASE = 110.0, 36.0
ESCALAS_SELLO = {"pequeno": 1.0, "mediano": 1.4, "grande": 1.9}
ANCHOS_SELLO = {k: round(ANCHO_BASE * v, 2) for k, v in ESCALAS_SELLO.items()}
PROPORCION_SELLO = ANCHO_BASE / ALTO_BASE  # ancho / alto
ALTO_FIRMA = 36.0  # alto de la firma a mano (sola, o encima del sello)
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

    def __init__(self, contenido_qr: str, titulo: str, firmante: str, detalle: str,
                 firma: Image.Image | None = None, con_sello: bool = True):
        self.con_sello = con_sello or not firma
        alto = ALTO_BASE + (ALTO_FIRMA if firma and self.con_sello else 0)
        super().__init__(box=layout.BoxConstraints(width=ANCHO_BASE, height=alto))
        self.datos = (contenido_qr, titulo, firmante, detalle)
        self.firma = firma

    def render(self) -> bytes:
        if not self.con_sello:  # solo la firma a mano, sin QR ni texto
            return self._dibujar_firma(0)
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
        if self.firma:  # la firma a mano, en el espacio de arriba del sello
            ops.append(self._dibujar_firma(ALTO_BASE))
        return b"\n".join(ops)

    def _dibujar_firma(self, base: float) -> bytes:
        """La imagen de la firma, centrada y tan grande como quepa desde "base"."""
        self.set_resource(content.ResourceType.XOBJECT, pdf_name("/Firma"),
                          pil_image(self.firma, self.writer))
        escala = min(ANCHO_BASE / self.firma.width, ALTO_FIRMA / self.firma.height)
        ancho, alto = self.firma.width * escala, self.firma.height * escala
        return b"q %.3f 0 0 %.3f %.3f %.3f cm /Firma Do Q" % (
            ancho, alto, (ANCHO_BASE - ancho) / 2, base + (ALTO_FIRMA - alto) / 2)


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
    proporcion: float = PROPORCION_SELLO,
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
    alto = ancho / proporcion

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
    codigo: str | None = None,
    imagen_firma: Image.Image | None = None,
    con_sello: bool = True,
) -> tuple[bytes, dict]:
    """Firma el PDF en memoria y devuelve (pdf_firmado, datos_de_la_firma).
    Si llega un código de verificación, el QR incluye el enlace para comprobarla."""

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
    ]
    if simple and firmante_registrado and firmante_registrado.get("correo"):
        lineas_qr.append(f"CUENTA: {firmante_registrado['correo']}")
    if codigo:
        lineas_qr.append(f"VERIFICAR: {URL_PUBLICA}/verificar/{codigo}")
    else:
        lineas_qr.append("Firma App")
    # Sin tildes ni ñ en el QR: así lo lee cualquier celular o lector
    contenido_qr = _sin_tildes("\n".join(lineas_qr))

    nombre_campo = f"Firma-{uuid.uuid4().hex[:8]}"
    fields.append_signature_field(
        writer,
        sig_field_spec=fields.SigFieldSpec(
            sig_field_name=nombre_campo,
            on_page=indice,
            box=_caja_sello(
                writer, indice, posicion, ancho, x, y,
                ANCHO_BASE / (ALTO_BASE + (ALTO_FIRMA if imagen_firma and con_sello else 0)),
            ),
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
        background=SelloVectorial(contenido_qr, titulo, firmante, detalle, imagen_firma, con_sello),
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
    datos = {
        "firmante": firmante,
        "identificacion": identificacion,
        "tipo": "simple" if simple else "certificado",
        "documento": nombre_documento,
        "lugar": lugar,
        "razon": razon,
        "fecha": ahora.isoformat(timespec="seconds"),
    }
    return salida.getvalue(), datos


# ---------------------------------------------------------------------------
# Verificación de un PDF firmado (lo usa cualquier persona, sin clave)
# ---------------------------------------------------------------------------

def _huella(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def analizar_pdf(datos: bytes) -> list[dict]:
    """Revisa cada firma del PDF: si la parte firmada sigue intacta, si se
    hicieron cambios después y si la firma está en el registro de Firma App."""
    try:
        lector = PdfFileReader(io.BytesIO(datos), strict=False)
        firmas = lector.embedded_signatures
    except Exception:
        raise HTTPException(400, "El archivo no es un PDF válido o está dañado.")

    resultados = []
    for firma in firmas:
        resultado = {"firmante": "", "fecha": None, "estado": "modificado",
                     "detalle": "", "registro": None}
        try:
            cert = firma.signer_cert
            resultado["firmante"] = cert.subject.native.get("common_name") or cert.subject.human_friendly
            estado = validate_pdf_signature(firma)
        except Exception:
            resultado["detalle"] = "La firma está dañada o no se puede leer."
            resultados.append(resultado)
            continue
        if estado.signer_reported_dt:
            resultado["fecha"] = estado.signer_reported_dt.astimezone(ZONA_HORARIA).isoformat(timespec="seconds")

        # La parte firmada del archivo: desde el inicio hasta el final de su ByteRange
        _, _, inicio2, largo2 = [int(v) for v in firma.byte_range]
        revision_firmada = datos[: inicio2 + largo2]
        encontrado = registro.buscar_huella(_huella(revision_firmada)) if registro.activo() else None
        if encontrado:
            resultado["registro"] = {k: v for k, v in encontrado.items() if k != "huella"}

        nivel = estado.modification_level
        if not estado.intact:
            resultado["estado"] = "modificado"
            resultado["detalle"] = "El contenido firmado fue alterado: el documento NO es el original."
        elif estado.coverage == SignatureCoverageLevel.ENTIRE_FILE or nivel in (
            ModificationLevel.NONE, ModificationLevel.LTA_UPDATES
        ):
            resultado["estado"] = "valido"
            resultado["detalle"] = "El documento no fue modificado después de esta firma."
        elif nivel == ModificationLevel.FORM_FILLING:
            resultado["estado"] = "valido"
            resultado["detalle"] = ("Después de esta firma solo se agregaron otras firmas o "
                                    "se llenaron campos permitidos.")
        else:
            resultado["estado"] = "cambios"
            resultado["detalle"] = ("El documento fue editado DESPUÉS de esta firma "
                                    "(se agregó o cambió contenido).")
        resultados.append(resultado)
    return resultados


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
    con_certificado: bool = Form(False),
    x_clave_acceso: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Imagen PNG del sello tal como saldrá (con un QR de muestra), para la
    vista previa donde se arrastra la firma."""
    firmante = identificar(request, x_clave_acceso, authorization)
    lugar = _texto_seguro(lugar, 60)
    fecha = datetime.now(ZONA_HORARIA).strftime("%Y-%m-%d %H:%M")
    if firmante and not con_certificado:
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


@app.post("/vista-firma")
async def vista_firma(
    request: Request,
    firma_imagen: UploadFile = File(...),
    x_clave_acceso: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """La firma a mano ya recortada y sin fondo, tal como saldrá en el PDF.
    Solo se procesa en memoria: no se guarda."""
    identificar(request, x_clave_acceso, authorization)
    datos = await _leer_limitado(firma_imagen, MAX_FIRMA_BYTES, "archivo de la firma")
    try:
        imagen = await run_in_threadpool(firma_manuscrita.preparar, datos)
    except ValueError as e:
        raise HTTPException(400, str(e))
    salida = io.BytesIO()
    imagen.save(salida, format="PNG")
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
    firma_imagen: UploadFile | None = File(None),
    con_sello: bool = Form(True),
    x_clave_acceso: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    firmante_registrado = identificar(request, x_clave_acceso, authorization)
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
    imagen_firma = None
    if firma_imagen is not None and firma_imagen.filename:
        datos_firma_mano = await _leer_limitado(firma_imagen, MAX_FIRMA_BYTES, "archivo de la firma")
        try:
            imagen_firma = await run_in_threadpool(firma_manuscrita.preparar, datos_firma_mano)
        except ValueError as e:
            raise HTTPException(400, str(e))
    nombre_doc = _nombre_seguro(pdf.filename)
    # Código único y difícil de adivinar para el enlace de verificación del QR
    codigo = secrets.token_urlsafe(9) if registro.activo() else None

    try:
        pdf_firmado, datos_firma = await run_in_threadpool(
            firmar_pdf, datos_pdf, nombre_doc, pagina, posicion, lugar, razon,
            datos_cert, contrasena, firmante_registrado, ANCHOS_SELLO[tamano], x, y, codigo,
            imagen_firma, con_sello,
        )
    except HTTPException:
        raise
    except Exception:
        # Mensaje genérico: no se muestra el detalle para no filtrar datos
        raise HTTPException(500, "No se pudo firmar el documento.")
    finally:
        # Soltar las referencias al certificado y la clave cuanto antes
        del datos_cert, contrasena

    if codigo:
        # Guardar en el registro: solo datos de la firma y la huella del PDF firmado
        try:
            await run_in_threadpool(
                registro.guardar, {**datos_firma, "codigo": codigo, "huella": _huella(pdf_firmado)}
            )
        except Exception:
            # Sin registro, el QR apuntaría a un código inexistente: no se entrega
            raise HTTPException(503, "No se pudo registrar la firma. Intenta de nuevo en un momento.")

    nombre_salida = Path(nombre_doc).stem + "_firmado.pdf"
    cabeceras = {
        "Content-Disposition": _descarga(nombre_salida),
        "X-Firmante": quote(datos_firma["firmante"]),
        "X-Tipo-Firma": datos_firma["tipo"],
        "Cache-Control": "no-store",
    }
    if codigo:
        cabeceras["X-Codigo-Verificacion"] = codigo
    return Response(content=pdf_firmado, media_type="application/pdf", headers=cabeceras)


CODIGO_VALIDO = re.compile(r"^[A-Za-z0-9_-]{8,32}$")


@app.get("/registro/{codigo}")
def ver_registro(codigo: str, request: Request):
    """Pública: datos de una firma registrada (lo que abre el QR)."""
    limitar_consultas(request)
    if not registro.activo() or not CODIGO_VALIDO.match(codigo):
        raise HTTPException(404, "No existe una firma con ese código.")
    try:
        encontrado = registro.buscar_codigo(codigo)
    except Exception:
        raise HTTPException(503, "El registro no está disponible. Intenta en un momento.")
    if not encontrado:
        raise HTTPException(404, "No existe una firma con ese código.")
    return {k: v for k, v in encontrado.items() if k != "huella"}


@app.post("/verificar-pdf")
async def verificar_pdf(request: Request, pdf: UploadFile = File(...)):
    """Pública: revisa las firmas de un PDF. El archivo solo se lee en memoria."""
    limitar_consultas(request)
    datos = await _leer_limitado(pdf, MAX_PDF_BYTES, "PDF")
    if b"%PDF-" not in datos[:1024]:
        raise HTTPException(400, "El archivo no es un PDF.")
    try:
        firmas = await run_in_threadpool(analizar_pdf, datos)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(500, "No se pudo revisar el documento.")
    return {"firmas": firmas}
