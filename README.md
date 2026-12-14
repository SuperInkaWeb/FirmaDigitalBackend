# Firma App — Backend

Servidor de Firma App: firma documentos PDF, verifica firmas y comprueba la identidad de los usuarios.

Frontend: https://github.com/SuperInkaWeb/FrimaDigitalFrontend

## Tecnologías

| Para qué | Tecnología |
|---|---|
| Servidor | Python 3.13 + FastAPI |
| Firma de PDF | pyHanko |
| Base de datos | PostgreSQL (Neon). En pruebas locales, SQLite |
| Inicio de sesión | Auth0 |
| Verificación de identidad | OpenCV, ONNX Runtime, RapidOCR y modelos YuNet, SFace y MiniFASNet |

La firma simple de la aplicación **no es una firma electrónica acreditada**.

## Instalación local

```bash
git clone https://github.com/SuperInkaWeb/FirmaDigitalBackend.git
cd FirmaDigitalBackend
python -m venv venv
venv\Scripts\activate          # Windows (en Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env         # y completar los valores
uvicorn main:app --reload --port 8000
```

Para comprobar que funciona: abrir http://127.0.0.1:8000/salud

## Configuración (variables de entorno)

| Variable | Obligatoria | Para qué |
|---|---|---|
| `CLAVE_ACCESO` | Sí | Clave de acceso cuando no hay cuentas |
| `ORIGENES_PERMITIDOS` | Sí | Dirección del frontend (CORS) |
| `URL_PUBLICA` | Sí | Dirección del frontend que va en el QR |
| `DATABASE_URL` | Sí en producción | Conexión a PostgreSQL |
| `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID` | Sí | Inicio de sesión |
| `SUPER_ADMIN_EMAIL` | Sí | Administrador principal |
| `CODIGO_ADMIN` | Sí | Código para crear más administradores |
| `CLAVE_FOTOS` | Sí | Activa la verificación de identidad y cifra las fotos |
| `MOSTRAR_DOCS` | No | `1` muestra `/docs` |
| `FACTILIZA_TOKEN`, `DATACIL_TOKEN` | No | Consulta de nombre por documento |
| `FIRMANTES` | No | Firmantes con clave personal |

Las claves reales van solo en el archivo `.env` o en el panel del servidor. Nunca en GitHub.

## Despliegue en Render, paso a paso

1. **Base de datos:** crear un proyecto en [Neon](https://neon.com) y copiar la cadena de conexión. Las tablas se crean solas.
2. **Auth0:** crear una aplicación de tipo *Single Page Application*. Anotar *Domain* y *Client ID*. En *Allowed Callback URLs*, *Allowed Logout URLs* y *Allowed Web Origins* poner la dirección del frontend.
3. **Render:** *New* → *Web Service* → elegir este repositorio.
4. Configurar:
   - Runtime: `Python`
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - Health Check Path: `/salud`
5. En *Environment*, agregar `PYTHON_VERSION=3.13.5` y las variables de la tabla de arriba.
6. Pulsar *Create Web Service* y esperar a que diga **Live**.
7. Abrir `https://<tu-servicio>.onrender.com/salud` para comprobarlo.
8. Poner esa dirección en la variable `NEXT_PUBLIC_API_URL` del frontend.

La verificación de identidad usa cerca de 450 MB de memoria: se necesitan al menos 512 MB.

## Mantenimiento en producción

- Cada cambio subido a `main` se publica solo.
- Si falla, revisar *Events* y *Logs* en Render.
- En el plan gratuito el servidor se apaga tras 15 minutos sin uso; la primera petición tarda cerca de 1 minuto.
- No cambiar `CLAVE_FOTOS` una vez que haya fotos guardadas.

## Rutas principales

| Método y ruta | Qué hace |
|---|---|
| `GET /salud` | Estado del servidor |
| `GET /yo`, `POST /yo` | Datos de la cuenta |
| `POST /yo/admin` | Hacerse administrador con el código |
| `POST /verificar-identidad/enlace` | Crea el enlace para tomar las fotos |
| `POST /verificar-identidad` | Revisa documento y selfie |
| `GET /verificar-identidad/enlace` | Datos del enlace y su código QR |
| `POST /vista-sello`, `POST /vista-firma` | Vistas previas |
| `POST /firmar` | Firma un PDF |
| `POST /verificar-pdf` | Comprueba las firmas de un PDF |
| `GET /registro/{codigo}` | Consulta una firma registrada |
| `GET /usuarios`, `POST /usuarios/rol`, `GET /usuarios/foto` | Solo administradores |

## Copia de seguridad de la base de datos

```bash
python respaldo.py guardar copia.sql      # crea la copia
python respaldo.py restaurar copia.sql    # agrega las filas en otra base
```

El programa pide la cadena de conexión y no la muestra. La copia contiene datos personales: **no subirla a GitHub**. Para leer las fotos se necesita la misma `CLAVE_FOTOS`.
