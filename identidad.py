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
        opciones.intra_op_num_threads = 1  # el servidor tiene muy poco procesador
        cv2.setNumThreads(1)
        _modelos.update(
            cv2=cv2,
            detector=cv2.FaceDetectorYN.create(str(CARPETA / "yunet.onnx"), "", (320, 320), 0.8),
            caras=cv2.FaceRecognizerSF.create(str(CARPETA / "sface.onnx"), ""),
            real=onnxruntime.InferenceSession(str(CARPETA / "antispoof.onnx"), opciones,
                                              providers=["CPUExecutionProvider"]),
            # Límite de 960 px: leer fotos más grandes gasta demasiada memoria
            lector=RapidOCR(params={"Global.log_level": "error", "Global.use_cls": False,
                                    "Det.limit_type": "max", "Det.limit_side_len": 960,
                                    "Rec.rec_batch_num": 1,
                                    "EngineConfig.onnxruntime.intra_op_num_threads": 1,
                                    "EngineConfig.onnxruntime.inter_op_num_threads": 1}),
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


def _enderezar(imagen: np.ndarray):
    """El documento puede venir de lado o al revés: se prueban los cuatro giros y
    se queda el que muestra la cara con más seguridad. Devuelve (imagen, cara)."""
    mejor = (imagen, None)
    for giros in range(4):
        girada = np.ascontiguousarray(np.rot90(imagen, giros))
        cara = _cara(girada)
        if cara is not None and (mejor[1] is None or cara[-1] > mejor[1][-1]):
            mejor = (girada, cara)
            if cara[-1] >= 0.9:  # cara clara: no hace falta probar los demás giros
                break
    return mejor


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


# País -> (texto del encabezado del documento, formato del número)
PAISES = {
    "EC": ("REPUBLICADELECUADOR", r"[0-9]{10}"),
    "PE": ("REPUBLICADELPERU", r"[0-9]{8}"),
    "CO": ("REPUBLICADECOLOMBIA", r"[0-9]{6,10}"),
    "AR": ("REPUBLICAARGENTINA", r"[0-9]{7,8}"),
}
_CODIGOS_MRZ = {"ECU": "EC", "PER": "PE", "COL": "CO", "ARG": "AR"}


def pais_del_documento(frente, atras=()) -> str:
    """El país que emitió el documento, según su encabezado o, si no se lee, según
    las líneas de lectura mecánica ('' si no está claro). No se usa la
    nacionalidad ni el lugar de nacimiento: pueden ser de otro país."""
    todo = _solo_letras(" ".join(frente))
    hallados = {p for p, (titulo, _) in PAISES.items() if titulo in todo}
    if not hallados:
        for texto in [*frente, *atras]:
            mrz = re.match(r"[I1][A-Z<](ECU|PER|COL|ARG)(?=[A-Z0-9<]*\d)", texto.replace(" ", "").upper())
            if mrz:
                hallados.add(_CODIGOS_MRZ[mrz.group(1)])
    return hallados.pop() if len(hallados) == 1 else ""


def contiene_numero(textos, numero: str, pais: str) -> bool:
    """True si el número aparece completo en alguna línea (se admiten guiones,
    puntos o espacios en medio, y el dígito verificador del DNI de Perú)."""
    for texto in textos:
        for grupo in re.findall(r"\d(?:[\d .,\-]*\d)?", texto):
            if re.fullmatch(r"\d{1,2}[ .\-]+\d{1,2}[ .\-]+\d{4}", grupo):
                continue  # es una fecha
            digitos = re.sub(r"\D", "", grupo)
            if digitos == numero or (pais == "PE" and len(digitos) == 9 and digitos[:8] == numero):
                return True
    return False


def contiene_numero_otro(textos, numero: str) -> bool:
    """Como contiene_numero, para documentos de otros países: el número puede llevar
    letras. Tiene que estar completo: no vale un pedazo, ni una fecha."""
    separador = r"[ .\-/]?"
    patron = re.compile(r"(?<![A-Z0-9])(?<!\d[ .\-/])" + separador.join(map(re.escape, numero))
                        + r"(?![A-Z0-9])(?![ .]\d)")
    for texto in textos:
        texto = re.sub(r"(?<!\d)(?:\d{1,2}[ ./\-]\d{1,2}[ ./\-]\d{4}|\d{4}[ ./\-]\d{1,2}[ ./\-]\d{1,2})(?!\d)",
                       "|", texto.upper())
        if patron.search(texto):
            return True
    return False


def _solo_letras(texto: str) -> str:
    plano = unicodedata.normalize("NFD", texto.upper())
    return re.sub(r"[^A-Z]", "", plano)


_PARTICULAS = {"DE", "DEL", "LA", "LAS", "LOS", "DA", "DO", "DOS", "VAN", "VON", "Y", "E"}


def contiene_nombre(textos, nombre: str) -> bool:
    """True si cada nombre y apellido escrito aparece en el documento. Los de una o
    dos letras tienen que ser una palabra completa; "de", "la"... no cuentan."""
    todo = _solo_letras(" ".join(textos))
    sueltas = {_solo_letras(p) for t in textos for p in re.split(r"[^\w]+|_", t)}
    partes = [p for p in map(_solo_letras, nombre.split()) if p not in _PARTICULAS]
    return len(partes) >= 2 and all(p and (p in sueltas or len(p) > 2 and p in todo) for p in partes)


# ---------------------------------------------------------------------------
# Lectura del número y el nombre del documento (Ecuador, Perú, Colombia y Argentina)
# ---------------------------------------------------------------------------

APELLIDOS = ("PRIMERAPELLIDO", "SEGUNDOAPELLIDO", "APELLIDOPATERNO", "APELLIDOMATERNO", "APELLIDOS")
NOMBRES = ("PRENOMBRES", "NOMBRES")
# El DNI de Argentina los rotula en singular: "Apellido / Surname", "Nombre / Name"
APELLIDOS_AR, NOMBRES_AR = ("APELLIDO",), ("NOMBRE",)
# Otras palabras impresas que nunca son parte de un nombre
ROTULOS = ("APELLIDO", "NOMBRE", "NACIONALIDAD", "FECHA", "SEXO", "LUGAR", "FIRMA", "REPUBLICA",
           "CEDULA", "IDENTIDAD", "DOCUMENTO", "REGISTRO", "CONDICION", "CIUDADANIA", "ESTADO",
           "CIVIL", "UBIGEO", "NACIONAL", "DIRECCION", "VENCIMIENTO", "EMISION", "SURNAME", "NUIP", "NUMERO",
           "EJEMPLAR", "TRAMITE", "PERSONAL", "ESTATURA", "EXPEDICION", "EXPIRACION")


def _cedula_valida(n: str) -> bool:
    """Dígito verificador de la cédula de Ecuador."""
    if len(n) != 10 or not (1 <= int(n[:2]) <= 24 or n[:2] == "30") or n[2] > "5":
        return False
    suma = sum(d * 2 - 9 if d * 2 > 9 else d * 2 for d in map(int, n[0:9:2])) + sum(map(int, n[1:8:2]))
    return (10 - suma % 10) % 10 == int(n[9])


def leer_numero(textos, pais: str) -> str:
    """El número de cédula o DNI que aparece en el documento ('' si no está claro)."""
    if pais in ("CO", "AR"):
        # Van con puntos de miles: 1.023.456.789 o 12.345.678
        hallados = set()
        for texto in textos:
            for grupo in re.findall(r"(?<![\d.,])\d{1,3}(?:[., ]{1,2}\d{3}){1,3}(?![.,]?\d)", texto):
                numero = re.sub(r"\D", "", grupo)
                if re.fullmatch(PAISES[pais][1], numero):
                    hallados.add(numero)
        if not hallados:  # sin puntos: solo si va junto a su rótulo o solo en la línea
            for texto in textos:
                solo = re.fullmatch(r"(?:N[UÚ]MERO|NUIP|DOCUMENTO|DNI)?[ .:]*(\d{7,10})", texto.strip().upper())
                if solo and re.fullmatch(PAISES[pais][1], solo.group(1)):
                    hallados.add(solo.group(1))
        return hallados.pop() if len(hallados) == 1 else ""
    for texto in textos:
        if pais == "EC":
            for grupo in re.findall(r"(?<!\d)\d{9}[ \-]?\d(?!\d)", texto):
                numero = re.sub(r"\D", "", grupo)
                if _cedula_valida(numero):
                    return numero
    if pais == "PE":
        # Con dígito verificador (12345678-9) o los 8 seguidos; las fechas llevan espacios
        for patron in (r"(?<!\d)(\d{8}) ?- ?\d(?!\d)", r"(?<!\d)(\d{8})(?!\d)"):
            for texto in textos:
                hallado = re.search(patron, texto)
                if hallado:
                    return hallado.group(1)
    return ""


def leer_nombre(textos, cajas, pais: str) -> str:
    """Nombres y apellidos según los rótulos impresos: el valor está al lado o
    justo debajo de cada rótulo. '' si no se encuentran ambos."""
    rotulos_apellido = APELLIDOS_AR if pais == "AR" else APELLIDOS
    rotulos_nombre = NOMBRES_AR if pais == "AR" else NOMBRES
    lineas = []
    for texto, caja in zip(textos, cajas):
        xs, ys = [float(p[0]) for p in caja], [float(p[1]) for p in caja]
        lineas.append((min(ys), min(xs), max(ys) - min(ys), texto.strip()))
    lineas.sort()

    def es_rotulo(texto: str) -> bool:
        limpio = _solo_letras(texto)
        return any(r in limpio for r in ROTULOS)

    def debajo(y, x, alto):
        """Las líneas de solo letras que siguen justo debajo de un rótulo."""
        limite = y + alto
        for y2, x2, alto2, t2 in lineas:
            # Se compara el centro: las cajas del rótulo y del valor se enciman
            if y2 + alto2 / 2 < y + alto * 0.9 or abs(x2 - x) > alto * 4:
                continue
            if (y2 - limite > alto2 * 1.2 or es_rotulo(t2)
                    or not re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)*", t2)):
                return
            yield t2
            limite = y2 + alto2

    def valor(rotulos) -> str:
        partes = []
        for y, x, alto, texto in lineas:
            limpio = _solo_letras(texto)
            rotulo = next((r for r in rotulos if r in limpio), None)
            # PRENOMBRES contiene NOMBRE; un rótulo de apellido no vale como nombre
            if not rotulo or (rotulos is rotulos_nombre and "APELLIDO" in limpio):
                continue
            despues = texto.split(":", 1)[1].strip() if ":" in texto else ""
            if despues and not es_rotulo(despues):
                partes.append(despues)
                continue
            partes.extend(debajo(y, x, alto))
        return " ".join(partes)

    def encima_de(rotulo) -> str:
        """La línea de solo letras justo encima de un rótulo."""
        for y, x, alto, texto in lineas:
            if _solo_letras(texto) != rotulo:
                continue
            previas = [(y2, t2) for y2, x2, alto2, t2 in lineas
                       if y - alto2 * 2.2 < y2 < y - alto2 * 0.4 and abs(x2 - x) < alto2 * 8
                       and not es_rotulo(t2) and re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)*", t2)]
            return max(previas)[1] if previas else ""
        return ""

    todo = _solo_letras(" ".join(textos))
    if pais == "CO" and ("IDENTIFICACIONPERSONAL" in todo or "NUIP" not in todo):
        # Cédula amarilla de Colombia: cada rótulo va debajo de su valor
        nombres, apellidos = encima_de("NOMBRES"), encima_de("APELLIDOS")
    else:
        nombres, apellidos = valor(rotulos_nombre), valor(rotulos_apellido)
    # Cédula de Ecuador anterior: un solo rótulo, apellidos arriba y nombres abajo
    for y, x, alto, texto in lineas:
        limpio = _solo_letras(texto)
        if "APELLIDOS" in limpio and "NOMBRES" in limpio:
            partes = list(debajo(y, x, alto))[:2]
            apellidos, nombres = partes if len(partes) == 2 else ("", "")
            break
    if not (nombres and apellidos) and "ECUADOR" in _solo_letras(" ".join(textos)):
        # En la cédula anterior el rótulo de arriba suele encimarse y leerse mal:
        # los apellidos y nombres son las dos líneas justo encima del lugar de nacimiento
        for y, x, alto, texto in lineas:
            if "LUGARDENAC" not in _solo_letras(texto):
                continue
            encima = [t for y2, x2, _, t in lineas
                      if y - alto * 4 < y2 < y - alto * 0.3 and abs(x2 - x) < alto * 3
                      and not es_rotulo(t) and re.fullmatch(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)*", t)]
            if len(encima) >= 2:
                apellidos, nombres = encima[-2:]
            break
    if not nombres or not apellidos:
        return ""
    completo = " ".join(f"{nombres} {apellidos}".split()).upper()
    return completo if 5 <= len(completo) <= 80 else ""


def preparar() -> None:
    """Carga los modelos por adelantado, para que la revisión tarde menos."""
    with _turno:
        _cargar()


def revisar(documento: bytes, selfie: bytes, numero: str = "",
            nombre_escrito: str = "", reverso: bytes | None = None,
            pais: str = "") -> tuple[str, dict]:
    """Devuelve (estado, datos). Si no llega el número, se lee del documento;
    datos trae "pais", "numero" y "nombre" leídos. Estados: verificado, sin_cara_documento,
    sin_cara_selfie, selfie_falsa, rostro_distinto, numero_no_visible,
    reverso_es_frente, reverso_ilegible, pais_no_leido (no se lee de qué país es, o
    no es uno de los admitidos), pais_distinto (no es del país ya registrado, si se indica),
    numero_no_leido y nombre_no_visible (solo si lo escribió la persona).
    Si pais no es uno de PAISES, es un documento de otro país: se comprueba que el
    número y el nombre escritos estén en la parte de adelante."""
    with _turno:
        m = _cargar()
        foto_doc, foto_yo = _leer(documento), _leer(selfie)
        foto_yo, cara_yo = _enderezar(foto_yo)  # por si el celular estaba girado
        # Para la selfie se exige una cara grande: una persona de cerca
        if cara_yo is None or cara_yo[2] < min(foto_yo.shape[:2]) * 0.2:
            return "sin_cara_selfie", {}
        foto_doc, cara_doc = _enderezar(foto_doc)
        if cara_doc is None:
            return "sin_cara_documento", {}
        datos = {"real": round(_puntaje_real(foto_yo, cara_yo), 2)}
        if datos["real"] < 0:
            return "selfie_falsa", datos
        datos["parecido"] = round(float(m["caras"].match(
            _rasgos(foto_doc, cara_doc), _rasgos(foto_yo, cara_yo),
            m["cv2"].FaceRecognizerSF_FR_COSINE)), 3)
        if datos["parecido"] < PARECIDO_MINIMO:
            return "rostro_distinto", datos
        textos_atras: list[str] = []
        if reverso is not None:
            # La parte de atrás: sin una cara grande y con texto que se pueda leer
            atras, cara_atras = _enderezar(_leer(reverso))
            if cara_atras is not None and cara_atras[2] > cara_doc[2] * 0.6:
                return "reverso_es_frente", datos
            def lineas(img):
                return list(m["lector"](img, use_det=True, use_cls=False, use_rec=True).txts or [])

            # Si salió de lado, sin cara que sirva de guía, se prueba girada
            textos_atras = lineas(atras)
            if len(textos_atras) < 3:
                textos_atras = lineas(np.ascontiguousarray(np.rot90(atras)))
        # La biblioteca recuerda las opciones de la llamada anterior: se piden siempre
        leido = m["lector"](foto_doc, use_det=True, use_cls=False, use_rec=True)
        textos = list(leido.txts or [])
        hallado = pais_del_documento(textos, textos_atras)
        if not hallado and not pais:
            return "pais_no_leido", datos
        if pais and hallado != pais and (hallado or pais in PAISES):
            return "pais_distinto" if hallado else "pais_no_leido", datos
        if not hallado:
            datos.update(pais=pais, numero=numero, nombre=nombre_escrito)
            if not contiene_numero_otro(textos, numero):
                return "numero_no_visible", datos
            if not contiene_nombre(textos, nombre_escrito):
                return "nombre_no_visible", datos
            return "verificado", datos
        if reverso is not None and len(textos_atras) < 3:
            return "reverso_ilegible", datos
        datos["pais"] = pais = hallado
        if numero and not re.fullmatch(PAISES[pais][1], numero):
            return "numero_no_visible", datos
        datos["numero"] = numero or leer_numero(textos, pais)
        datos["nombre"] = leer_nombre(textos, leido.boxes if textos else [], pais)
        if not datos["numero"]:
            return "numero_no_leido", datos
        if not contiene_numero(textos, datos["numero"], pais):
            return "numero_no_visible", datos
        if nombre_escrito and not contiene_nombre(textos, nombre_escrito):
            return "nombre_no_visible", datos
        return "verificado", datos
