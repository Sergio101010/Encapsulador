"""Capa de aplicación (OSI 7, 6 y 5): arma y lee los mensajes HTTP y DNS.

Todo el texto se codifica en UTF-8 y las longitudes se cuentan en BYTES, no en caracteres
(por ejemplo "¿" ocupa 2 bytes). Esto es justo lo que hace la capa de presentación de OSI.

Patrón que se repite en todas las capas del proyecto:
  - encapsular: construye los bytes y luego los "describe" en una Capa (campos, tamaños, hex).
  - desencapsular: valida los bytes recibidos y usa la MISMA función de descripción.
"""
from __future__ import annotations

import random
import re
import struct

from .modelos import (
    Capa,
    Desencapsulado,
    ErrorCapa,
    ErrorValidacion,
    Paso,
    campo_bytes,
    campo_entero,
    crear_capa,
)

ID = "aplicacion"
NOMBRE = "Aplicación"
OSI = [7, 6, 5]
DISPOSITIVO = "Host (equipo final)"
EXPLICACION_TX = (
    "Convierte lo que escribe el usuario en un mensaje del protocolo elegido (HTTP o DNS) y lo "
    "codifica en bytes (UTF-8). En el modelo OSI esto reúne la capa 7 (aplicación), la 6 "
    "(presentación: codificación) y la 5 (sesión)."
)
EXPLICACION_RX = (
    "Interpreta los bytes recibidos según el protocolo, valida el mensaje y recupera el texto "
    "original que escribió el usuario."
)

# Protocolos disponibles.
PROTOCOLOS = {
    "HTTP": {
        "transporte": "TCP",
        "puerto_destino": 80,
        "etiqueta_mensaje": "Cuerpo del mensaje",
        "ejemplo": "Hola, ¿cómo estás?",
    },
    "DNS": {
        "transporte": "UDP",
        "puerto_destino": 53,
        "etiqueta_mensaje": "Nombre de dominio",
        "ejemplo": "www.example.com",
    },
}
PUERTO_ORIGEN_POR_DEFECTO = 50432  # puerto efímero (rango dinámico 49152-65535)
_PROTOCOLO_POR_PUERTO = {datos["puerto_destino"]: nombre for nombre, datos in PROTOCOLOS.items()}


def listar_protocolos() -> list[dict]:
    """Protocolos disponibles, con la información que necesita el formulario."""
    return [
        {
            "protocolo": nombre,
            "transporte": datos["transporte"],
            "puerto_origen": PUERTO_ORIGEN_POR_DEFECTO,
            "puerto_destino": datos["puerto_destino"],
            "etiqueta_mensaje": datos["etiqueta_mensaje"],
            "ejemplo": datos["ejemplo"],
        }
        for nombre, datos in PROTOCOLOS.items()
    ]


def protocolo_por_puerto(puerto: int) -> str | None:
    """El receptor identifica el servicio por el puerto destino (80 = HTTP, 53 = DNS)."""
    return _PROTOCOLO_POR_PUERTO.get(puerto)


def _error(codigo: str, mensaje: str, pasos: list[Paso], capa: Capa | None = None) -> Desencapsulado:
    return Desencapsulado(capa, b"", pasos, ErrorCapa(ID, codigo, mensaje))


# ===========================================================================
# HTTP
# ===========================================================================
_DESCRIPCIONES_HTTP = {
    "host": "Equipo al que va dirigida la petición.",
    "content-type": "Tipo de contenido del cuerpo y su codificación de caracteres.",
    "content-length": "Tamaño del cuerpo en BYTES (no en caracteres): el receptor lo usa para validar.",
    "connection": "Indica si la conexión se mantiene abierta o se cierra al terminar.",
}


def _cabecera_http(longitud_cuerpo: int, host: str) -> bytes:
    lineas = [
        "POST /mensaje HTTP/1.1",
        f"Host: {host}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {longitud_cuerpo}",
        "Connection: close",
    ]
    return ("\r\n".join(lineas) + "\r\n\r\n").encode("ascii")


def _describir_http(datos: bytes, receptor: bool) -> Capa:
    """Describe una petición HTTP ya construida (o ya recibida) en campos."""
    fin_cabecera = datos.find(b"\r\n\r\n") + 4
    cabecera, cuerpo = datos[:fin_cabecera], datos[fin_cabecera:]
    campos = []
    for indice, linea in enumerate(cabecera[:-4].split(b"\r\n")):
        texto = linea.decode("ascii", "replace")
        if indice == 0:
            nombre, descripcion = "Línea de petición", "Método (POST), recurso y versión de HTTP."
        else:
            nombre = texto.split(":", 1)[0]
            descripcion = _DESCRIPCIONES_HTTP.get(nombre.lower(), "Cabecera HTTP.")
        campos.append(campo_bytes(nombre, texto, linea + b"\r\n", descripcion))
    campos.append(
        campo_bytes("Línea en blanco", "CRLF", b"\r\n", "Separa las cabeceras del cuerpo.")
    )
    campos.append(
        campo_bytes(
            "Cuerpo (mensaje)",
            cuerpo.decode("utf-8", "replace"),
            cuerpo,
            "El mensaje del usuario codificado en UTF-8.",
        )
    )
    return crear_capa(
        id=ID,
        nombre=NOMBRE,
        osi=OSI,
        pdu="Datos",
        dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos,
        datos=datos,
        bytes_encabezado=len(cabecera),
    )


def _encapsular_http(mensaje: str, ip_destino: str) -> Capa:
    cuerpo = mensaje.encode("utf-8")
    return _describir_http(_cabecera_http(len(cuerpo), ip_destino) + cuerpo, receptor=False)


def _desencapsular_http(datos: bytes) -> Desencapsulado:
    pasos: list[Paso] = []
    fin = datos.find(b"\r\n\r\n")
    if fin < 0:
        pasos.append(Paso(ID, "Interpretar petición HTTP", "ERROR", "No se encontró la línea en blanco que separa cabeceras y cuerpo."))
        return _error("HTTP_MALFORMADO", "La petición HTTP no tiene la línea en blanco que separa cabeceras y cuerpo.", pasos)
    cuerpo = datos[fin + 4 :]
    try:
        lineas = datos[:fin].decode("ascii").split("\r\n")
        metodo, recurso, version = lineas[0].split(" ")
        cabeceras = {}
        for linea in lineas[1:]:
            nombre, valor = linea.split(":", 1)
            cabeceras[nombre.strip().lower()] = valor.strip()
        if not version.startswith("HTTP/"):
            raise ValueError("versión")
    except (UnicodeDecodeError, ValueError):
        pasos.append(Paso(ID, "Interpretar petición HTTP", "ERROR", "La línea de petición o las cabeceras tienen un formato inválido."))
        return _error("HTTP_MALFORMADO", "La petición HTTP tiene un formato inválido.", pasos)
    capa = _describir_http(datos, receptor=True)
    pasos.append(Paso(ID, "Interpretar petición HTTP", "OK", f"{metodo} {recurso} {version}, {len(cabeceras)} cabeceras."))

    longitud = cabeceras.get("content-length", "")
    if not longitud.isdigit() or int(longitud) != len(cuerpo):
        pasos.append(Paso(ID, "Verificar Content-Length", "ERROR", f"La cabecera dice {longitud or 'nada'} bytes y el cuerpo mide {len(cuerpo)} bytes."))
        return _error("CONTENT_LENGTH_NO_COINCIDE", "Content-Length no coincide con el tamaño real del cuerpo.", pasos, capa)
    pasos.append(Paso(ID, "Verificar Content-Length", "OK", f"El cuerpo mide {len(cuerpo)} bytes, igual que Content-Length."))

    try:
        mensaje = cuerpo.decode("utf-8")
    except UnicodeDecodeError:
        pasos.append(Paso(ID, "Decodificar UTF-8", "ERROR", "El cuerpo no es UTF-8 válido."))
        return _error("UTF8_INVALIDO", "El cuerpo del mensaje no es UTF-8 válido.", pasos, capa)
    pasos.append(Paso(ID, "Decodificar UTF-8", "OK", f"{len(cuerpo)} bytes → {len(mensaje)} caracteres."))
    return Desencapsulado(capa, cuerpo, pasos, None, {"mensaje": mensaje, "protocolo": "HTTP"})


# ===========================================================================
# DNS (consulta tipo A sobre UDP)
# ===========================================================================
_ETIQUETA_VALIDA = re.compile(rb"[A-Za-z0-9_-]+")


def _codificar_nombre(dominio: str) -> bytes:
    """Codifica un nombre de dominio en el formato de DNS: longitud + etiqueta, ..., 0x00.

    Los nombres con tildes o ñ se convierten a "punycode" (xn--...), como hace DNS de verdad.
    """
    dominio = dominio.strip().rstrip(".")
    if not dominio:
        raise ErrorValidacion("Escribe un nombre de dominio, por ejemplo www.example.com.")
    salida = b""
    for etiqueta in dominio.split("."):
        if not etiqueta:
            raise ErrorValidacion("El nombre de dominio tiene una etiqueta vacía (revisa los puntos).")
        try:
            codificada = etiqueta.encode("ascii")
        except UnicodeEncodeError:
            try:
                codificada = etiqueta.encode("idna")  # punycode
            except UnicodeError:
                raise ErrorValidacion(f"La etiqueta '{etiqueta}' no se puede convertir a un nombre de dominio.") from None
        if not _ETIQUETA_VALIDA.fullmatch(codificada):
            raise ErrorValidacion("Cada etiqueta del dominio solo puede tener letras, números, guiones y guion bajo.")
        if len(codificada) > 63:
            raise ErrorValidacion("Cada etiqueta del dominio puede medir como máximo 63 bytes.")
        salida += bytes([len(codificada)]) + codificada
    salida += b"\x00"
    if len(salida) > 255:
        raise ErrorValidacion("El nombre de dominio codificado puede medir como máximo 255 bytes.")
    return salida


def _leer_nombre(datos: bytes, posicion: int) -> tuple[str, int]:
    """Lee un QNAME. Devuelve (dominio, posición siguiente). Lanza ValueError si es inválido."""
    etiquetas = []
    while True:
        if posicion >= len(datos):
            raise ValueError("El nombre termina antes de tiempo.")
        longitud = datos[posicion]
        posicion += 1
        if longitud == 0:
            break
        if longitud & 0xC0:
            raise ValueError("Las etiquetas comprimidas no están soportadas en una consulta.")
        etiqueta = datos[posicion : posicion + longitud]
        if len(etiqueta) < longitud:
            raise ValueError("Una etiqueta del nombre está incompleta.")
        posicion += longitud
        if etiqueta[:4].lower() == b"xn--":
            etiquetas.append(etiqueta.decode("idna"))
        else:
            etiquetas.append(etiqueta.decode("ascii"))
    return ".".join(etiquetas), posicion


def _describir_dns(datos: bytes, receptor: bool) -> Capa:
    """Describe una consulta DNS ya construida (o ya recibida) en campos."""
    id_consulta, banderas, qd, an, ns, ar = struct.unpack("!6H", datos[:12])
    dominio, fin_nombre = _leer_nombre(datos, 12)
    qtipo, qclase = struct.unpack("!2H", datos[fin_nombre : fin_nombre + 4])
    campos = [
        campo_entero("ID de consulta", id_consulta, id_consulta, 16, "Número que permite emparejar la respuesta con esta consulta."),
        campo_entero("Flags", f"0x{banderas:04X} (consulta estándar, RD={(banderas >> 8) & 1})", banderas, 16, "QR=0 indica consulta; RD=1 pide resolución recursiva."),
        campo_entero("QDCOUNT", qd, qd, 16, "Cantidad de preguntas en el mensaje."),
        campo_entero("ANCOUNT", an, an, 16, "Cantidad de respuestas (0 en una consulta)."),
        campo_entero("NSCOUNT", ns, ns, 16, "Cantidad de registros de autoridad (0 en una consulta)."),
        campo_entero("ARCOUNT", ar, ar, 16, "Cantidad de registros adicionales (0 en una consulta)."),
        campo_bytes("QNAME", dominio, datos[12:fin_nombre], "Nombre consultado: cada etiqueta lleva su longitud y termina en 0x00."),
        campo_entero("QTYPE", f"{qtipo} ({'A' if qtipo == 1 else '?'})", qtipo, 16, "Tipo de registro pedido: A = dirección IPv4."),
        campo_entero("QCLASS", f"{qclase} ({'IN' if qclase == 1 else '?'})", qclase, 16, "Clase de red: IN = Internet."),
    ]
    return crear_capa(
        id=ID,
        nombre=NOMBRE,
        osi=OSI,
        pdu="Datos",
        dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos,
        datos=datos,
        bytes_encabezado=12,
    )


def _encapsular_dns(dominio: str, id_consulta: int | None) -> Capa:
    if id_consulta is None:
        id_consulta = random.randint(0, 0xFFFF)
    cabecera = struct.pack("!6H", id_consulta, 0x0100, 1, 0, 0, 0)  # 0x0100 = consulta con RD=1
    pregunta = _codificar_nombre(dominio) + struct.pack("!2H", 1, 1)  # QTYPE=A, QCLASS=IN
    return _describir_dns(cabecera + pregunta, receptor=False)


def _desencapsular_dns(datos: bytes) -> Desencapsulado:
    pasos: list[Paso] = []
    if len(datos) < 12:
        pasos.append(Paso(ID, "Interpretar cabecera DNS", "ERROR", f"Llegaron {len(datos)} bytes; la cabecera DNS mide 12."))
        return _error("DNS_MALFORMADO", "El mensaje DNS es más corto que su cabecera (12 bytes).", pasos)
    _, banderas, preguntas, *_ = struct.unpack("!6H", datos[:12])
    if banderas & 0x8000 or preguntas != 1:
        pasos.append(Paso(ID, "Interpretar cabecera DNS", "ERROR", "Se esperaba una consulta (QR=0) con exactamente una pregunta."))
        return _error("DNS_MALFORMADO", "El mensaje no es una consulta DNS con una sola pregunta.", pasos)
    pasos.append(Paso(ID, "Interpretar cabecera DNS", "OK", "Consulta estándar con 1 pregunta."))
    try:
        dominio, fin_nombre = _leer_nombre(datos, 12)
        if len(datos) < fin_nombre + 4:
            raise ValueError("Faltan QTYPE y QCLASS.")
    except (ValueError, UnicodeError) as error:
        pasos.append(Paso(ID, "Leer el nombre consultado", "ERROR", str(error)))
        return _error("DNS_MALFORMADO", f"El nombre consultado es inválido: {error}", pasos)
    capa = _describir_dns(datos, receptor=True)
    pasos.append(Paso(ID, "Leer el nombre consultado", "OK", f"Nombre: {dominio}"))
    return Desencapsulado(capa, datos[12:], pasos, None, {"mensaje": dominio, "protocolo": "DNS"})


# ===========================================================================
# Interfaz pública de la capa
# ===========================================================================
def encapsular(protocolo: str, mensaje: str, ip_destino: str, id_consulta: int | None = None) -> Capa:
    """Arma el PDU de aplicación (HTTP o DNS) a partir del mensaje del usuario."""
    if protocolo == "HTTP":
        return _encapsular_http(mensaje, ip_destino)
    if protocolo == "DNS":
        return _encapsular_dns(mensaje, id_consulta)
    raise ErrorValidacion(f"Protocolo no soportado: {protocolo}. Disponibles: {', '.join(PROTOCOLOS)}.")


def desencapsular(protocolo: str, datos: bytes) -> Desencapsulado:
    """Interpreta los bytes recibidos y recupera el mensaje (en info['mensaje'])."""
    if protocolo == "HTTP":
        return _desencapsular_http(datos)
    if protocolo == "DNS":
        return _desencapsular_dns(datos)
    raise ErrorValidacion(f"Protocolo no soportado: {protocolo}. Disponibles: {', '.join(PROTOCOLOS)}.")


def tamano_maximo_mensaje(protocolo: str, espacio: int, ip_destino: str) -> int:
    """Mayor mensaje que cabe en `espacio` bytes de PDU de aplicación (-1 si ni uno de 1 byte).

    Para HTTP se cuenta en bytes del cuerpo; para DNS, en caracteres de un dominio ASCII.
    """
    if protocolo == "HTTP":
        def longitud(n: int) -> int:
            return len(_cabecera_http(n, ip_destino)) + n

        if longitud(1) > espacio:
            return -1
        menor, mayor = 1, espacio  # búsqueda binaria: la longitud crece con n
        while menor < mayor:
            medio = (menor + mayor + 1) // 2
            if longitud(medio) <= espacio:
                menor = medio
            else:
                mayor = medio - 1
        return menor
    # DNS: 12 (cabecera) + (n + 2) (QNAME) + 4 (QTYPE y QCLASS)
    maximo = espacio - 18
    return maximo if maximo >= 1 else -1
