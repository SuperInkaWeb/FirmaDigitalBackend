"""Verificación de identidad propia, sin servicios externos para las fotos:
foto del documento + selfie tomada con la cámara.

Comprueba tres cosas:
  1. que el número escrito aparezca en la foto del documento (lectura de texto),
  2. que la cara de la selfie sea la del documento (modelo SFace),
  3. que la selfie no parezca una foto de una foto o de una pantalla (MiniFASNet).

Límites: no detecta un documento bien falsificado o editado, y la revisión de
"foto real" puede engañarse. Sirve para un uso interno, no como prueba legal.
Los modelos están en la carpeta modelos/ con sus licencias (MIT y Apache 2.0).
"""

import io
import re
import threading
import unicodedata
from pathlib import Path

import numpy as np
from PIL import Image, ImageOps

CARPETA = Path(__file__).with_name("modelos")
PARECIDO_MINIMO = 0.363  # umbral recomendado por OpenCV para SFace (similitud coseno)
MAX_PIXELES = 40_000_000

# Un análisis a la vez: el servidor es pequeño y los modelos comparten memoria
_turno = threading.Lock()
_modelos: dict = {}


def _cargar() -> dict:
    if not _modelos:
        import cv2
        import onnxruntime
        from rapidocr import RapidOCR

        opciones = onnxruntime.SessionOptions()
        opciones.enable_cpu_mem_arena = False  # no retener memoria entre análisis
        _modelos.update(
            cv2=cv2,
            detector=cv2.FaceDetectorYN.create(str(CARPETA / "yunet.onnx"), "", (320, 320), 0.8),
            caras=cv2.FaceRecognizerSF.create(str(CARPETA / "sface.onnx"), ""),
            real=onnxruntime.InferenceSession(str(CARPETA / "antispoof.onnx"), opciones,
                                              providers=["CPUExecutionProvider"]),
            # Límite de 960 px: leer fotos más grandes gasta demasiada memoria
            lector=RapidOCR(params={"Global.log_level": "error", "Global.use_cls": False,
                                    "Det.limit_type": "max", "Det.limit_side_len": 960,
                                    "Rec.rec_batch_num": 1}),
        )
    return _modelos


def _leer(datos: bytes) -> np.ndarray:
    """Imagen en formato BGR, derecha y de tamaño moderado. ValueError si no sirve."""
    try:
        imagen = Image.open(io.BytesIO(datos))
        if imagen.format not in ("PNG", "JPEG") or imagen.width * imagen.height > MAX_PIXELES:
            raise ValueError
        imagen = ImageOps.exif_transpose(imagen).convert("RGB")
    except Exception:
        raise ValueError("Las fotos deben ser imágenes JPG o PNG.")
    imagen.thumbnail((1280, 1280))
    return np.asarray(imagen)[:, :, ::-1].copy()


def reducir(datos: bytes) -> bytes:
    """Copia en JPG comprimido (sin datos ocultos como la ubicación) para guardar."""
    salida = io.BytesIO()
    Image.fromarray(_leer(datos)[:, :, ::-1]).save(salida, "JPEG", quality=80, optimize=True)
    return salida.getvalue()


def _cara(imagen: np.ndarray) -> np.ndarray | None:
    """La cara más grande: [x, y, ancho, alto, puntos..., confianza]."""
    detector = _modelos["detector"]
    detector.setInputSize((imagen.shape[1], imagen.shape[0]))
    _, caras = detector.detect(imagen)
    return None if caras is None else max(caras, key=lambda c: c[2] * c[3])


def _rasgos(imagen: np.ndarray, cara: np.ndarray) -> np.ndarray:
    caras = _modelos["caras"]
    return caras.feature(caras.alignCrop(imagen, cara)).copy()


def _puntaje_real(imagen: np.ndarray, cara: np.ndarray) -> float:
    """Mayor que 0: parece una persona de verdad frente a la cámara."""
    cv2 = _modelos["cv2"]
    x, y, ancho, alto = [float(v) for v in cara[:4]]
    lado = int(max(ancho, alto) * 1.5)
    x0, y0 = int(x + ancho / 2 - lado / 2), int(y + alto / 2 - lado / 2)
    margen = lado  # rellena con reflejo lo que se salga de la foto
    grande = cv2.copyMakeBorder(imagen, margen, margen, margen, margen, cv2.BORDER_REFLECT_101)
    recorte = grande[y0 + margen: y0 + margen + lado, x0 + margen: x0 + margen + lado]
    recorte = cv2.resize(recorte[:, :, ::-1], (128, 128),
                         interpolation=cv2.INTER_AREA if lado > 128 else cv2.INTER_LANCZOS4)
    entrada = recorte.transpose(2, 0, 1)[None].astype(np.float32) / 255.0
    sesion = _modelos["real"]
    real, falso = sesion.run(None, {sesion.get_inputs()[0].name: entrada})[0][0]
    return float(real - falso)


def contiene_numero(textos, numero: str) -> bool:
    """True si el número aparece completo en alguna línea (se admiten guiones,
    puntos o espacios en medio, y el dígito verificador del DNI de Perú)."""
    for texto in textos:
        for grupo in re.findall(r"\d(?:[\d .\-]*\d)?", texto):
            digitos = re.sub(r"\D", "", grupo)
            if digitos == numero or (len(numero) == 8 and len(digitos) == 9 and digitos[:8] == numero):
                return True
    return False


def _solo_letras(texto: str) -> str:
    plano = unicodedata.normalize("NFD", texto.upper())
    return re.sub(r"[^A-Z]", "", plano)


def contiene_nombre(textos, nombre: str) -> bool:
    """True si cada nombre y apellido escrito aparece en el documento."""
    todo = _solo_letras(" ".join(textos))
    return all(_solo_letras(p) in todo for p in nombre.split() if len(p) > 2)


def revisar(documento: bytes, selfie: bytes, numero: str,
            nombre_escrito: str = "") -> tuple[str, dict]:
    """Devuelve (estado, puntajes). Estados: verificado, sin_cara_documento,
    sin_cara_selfie, selfie_falsa, rostro_distinto, numero_no_visible,
    nombre_no_visible (solo si el nombre lo escribió la persona)."""
    with _turno:
        m = _cargar()
        foto_doc, foto_yo = _leer(documento), _leer(selfie)
        cara_yo = _cara(foto_yo)
        # Para la selfie se exige una cara grande: una persona de cerca
        if cara_yo is None or cara_yo[2] < foto_yo.shape[1] * 0.2:
            return "sin_cara_selfie", {}
        cara_doc = _cara(foto_doc)
        if cara_doc is None:
            return "sin_cara_documento", {}
        puntajes = {"real": round(_puntaje_real(foto_yo, cara_yo), 2)}
        if puntajes["real"] < 0:
            return "selfie_falsa", puntajes
        puntajes["parecido"] = round(float(m["caras"].match(
            _rasgos(foto_doc, cara_doc), _rasgos(foto_yo, cara_yo),
            m["cv2"].FaceRecognizerSF_FR_COSINE)), 3)
        if puntajes["parecido"] < PARECIDO_MINIMO:
            return "rostro_distinto", puntajes
        textos = m["lector"](foto_doc).txts or []
        if not contiene_numero(textos, numero):
            return "numero_no_visible", puntajes
        if nombre_escrito and not contiene_nombre(textos, nombre_escrito):
            return "nombre_no_visible", puntajes
        return "verificado", puntajes
