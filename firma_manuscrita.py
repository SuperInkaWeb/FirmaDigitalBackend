"""La firma a mano (dibujada en la pantalla o fotografiada en un papel) que se
pone encima del sello. Solo vive en memoria: no se guarda en ningún lado.
"""

import io

import cv2
import numpy as np
from PIL import Image, ImageChops, ImageFilter, ImageOps

MAX_PIXELES = 40_000_000  # evita imágenes enormes que llenen la memoria


def _sin_manchas(trazo: Image.Image) -> tuple[int, int, int, int] | None:
    """Recuadro de la firma sin contar motitas sueltas de la foto (si contaran,
    la firma saldría diminuta en el PDF). Se miran manchas, no grosor, para no
    cortar los trazos de un lapicero fino."""
    negro = (np.asarray(trazo) > 60).astype(np.uint8)
    _, _, manchas, _ = cv2.connectedComponentsWithStats(negro, connectivity=8)
    manchas = manchas[1:]  # la primera es el fondo
    if not len(manchas):
        return None
    areas = manchas[:, cv2.CC_STAT_AREA]
    x, y, ancho, alto, _ = manchas[areas >= min(areas.max(), max(30, areas.max() * 0.02))].T
    return (max(0, int(x.min()) - 8), max(0, int(y.min()) - 8),
            min(trazo.width, int((x + ancho).max()) + 8), min(trazo.height, int((y + alto).max()) + 8))


def preparar(datos: bytes) -> Image.Image:
    """Deja solo los trazos (negros, fondo transparente) y recorta lo vacío.
    Lanza ValueError con un mensaje para la persona si la imagen no sirve."""
    try:
        imagen = Image.open(io.BytesIO(datos))
        if imagen.format not in ("PNG", "JPEG") or imagen.width * imagen.height > MAX_PIXELES:
            raise ValueError
        imagen = ImageOps.exif_transpose(imagen)  # las fotos del celular vienen giradas
        imagen = imagen.convert("RGBA")
    except Exception:
        raise ValueError("La firma debe ser una imagen PNG o JPG.")
    imagen.thumbnail((1800, 1800))
    transparente = imagen.getchannel("A").histogram()[0] > imagen.width * imagen.height / 2
    papel = Image.new("RGBA", imagen.size, "white")
    gris = Image.alpha_composite(papel, imagen).convert("L")

    if transparente:
        # Dibujada en la pantalla: ya viene sin fondo, se respetan sus bordes suaves
        trazo = ImageOps.invert(gris).point(lambda v: min(255, v * 3 // 2))
    else:
        # Color del papel en cada zona (así las sombras de una foto no se pintan)
        chica = gris.resize((max(1, gris.width // 6), max(1, gris.height // 6)), Image.BOX)
        fondo = (chica.filter(ImageFilter.MaxFilter(7)).filter(ImageFilter.GaussianBlur(3))
                 .resize(gris.size, Image.BILINEAR))
        oscuro = ImageChops.subtract(fondo, gris)  # cuánto más oscuro que el papel
        trazo = oscuro.point(lambda v: 0 if v < 35 else min(255, (v - 35) * 4))

    # Para recortar no cuentan las motitas sueltas: achicarían la firma en el PDF
    caja = trazo.getbbox()
    if caja and not transparente:
        caja = _sin_manchas(trazo) or caja
    pintado = sum(trazo.histogram()[128:]) / (trazo.width * trazo.height)
    if not caja or pintado < 0.0005:
        raise ValueError("No se ve ninguna firma en la imagen.")
    if pintado > 0.35:
        raise ValueError("La imagen no parece una firma. Usa tinta oscura sobre papel blanco.")
    trazo = trazo.crop(caja)
    negro = Image.new("L", trazo.size, 0)
    return Image.merge("LA", (negro, trazo)).convert("RGBA")
