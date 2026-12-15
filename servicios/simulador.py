"""Orquestador del simulador: une las cinco capas del emisor, el medio y las del receptor.

Aquí NO hay lógica de protocolos (eso vive en `capas/`). Este módulo:
  1. valida y completa los parámetros que llegan de la API;
  2. encadena las capas hacia abajo en el emisor (simular_envio);
  3. simula el medio (con ruido opcional) y encadena las capas hacia arriba en el receptor
     (simular_recepcion), siempre trabajando solo con bytes.
"""
from __future__ import annotations

import random
import struct

from capas import aplicacion, enlace, fisica, red, transporte
from capas.modelos import ErrorCapa, ErrorValidacion, Paso
from capas.utilidades import (
    bytes_a_bits,
    bytes_a_hex,
    hex_a_bytes,
    normalizar_ip,
    normalizar_mac,
)

LIMITE_MENSAJE = 100_000  # caracteres; evita trabajo inútil con textos enormes
MTU_MINIMA, MTU_MAXIMA = 68, 1500  # 68 = mínimo de IPv4 (RFC 791); 1500 = Ethernet

POR_DEFECTO = {
    "origen": {"ip": "192.168.1.10", "mac": "AA:BB:CC:00:00:01"},
    "destino": {"ip": "192.168.1.20", "mac": "AA:BB:CC:00:00:02"},
    "mtu": 1500,
    "ttl": 64,
}


# ===========================================================================
# Validación de parámetros
# ===========================================================================
def _entero(valor: object, descripcion: str, minimo: int, maximo: int) -> int:
    """Acepta un entero (o texto con solo dígitos) dentro de [minimo, maximo]."""
    es_texto_numerico = isinstance(valor, str) and valor.strip().isdigit()
    if isinstance(valor, bool) or not (isinstance(valor, int) or es_texto_numerico):
        raise ErrorValidacion(f"{descripcion} debe ser un número entero entre {minimo} y {maximo}.")
    numero = int(valor)
    if not minimo <= numero <= maximo:
        raise ErrorValidacion(f"{descripcion} debe ser un número entero entre {minimo} y {maximo}.")
    return numero


def _con_contexto(funcion, valor: object, etiqueta: str) -> str:
    """Ejecuta una validación y antepone la etiqueta del campo al mensaje de error."""
    try:
        return funcion(valor)
    except ErrorValidacion as error:
        raise ErrorValidacion(f"{etiqueta}: {error}") from None


def _objeto(datos: dict, clave: str) -> dict:
    bruto = datos.get(clave, {})
    if bruto is None:
        bruto = {}
    if not isinstance(bruto, dict):
        raise ErrorValidacion(f"'{clave}' debe ser un objeto JSON.")
    return bruto


def _ip_y_mac(datos: dict, clave: str, etiqueta: str) -> dict:
    """Lee y valida ip y mac de 'origen', 'destino' o 'receptor' (con valores por defecto)."""
    bruto = _objeto(datos, clave)
    por_defecto = POR_DEFECTO["origen" if clave == "origen" else "destino"]
    return {
        "ip": _con_contexto(normalizar_ip, bruto.get("ip", por_defecto["ip"]), f"IP de {etiqueta}"),
        "mac": _con_contexto(normalizar_mac, bruto.get("mac", por_defecto["mac"]), f"MAC de {etiqueta}"),
    }


def _validar_envio(datos: object) -> dict:
    if not isinstance(datos, dict):
        raise ErrorValidacion("El cuerpo de la petición debe ser un objeto JSON.")
    protocolo = datos.get("protocolo", "HTTP")
    if not isinstance(protocolo, str) or protocolo.upper() not in aplicacion.PROTOCOLOS:
        raise ErrorValidacion(f"Protocolo no soportado. Disponibles: {', '.join(aplicacion.PROTOCOLOS)}.")
    protocolo = protocolo.upper()

    mensaje = datos.get("mensaje")
    if not isinstance(mensaje, str) or not mensaje.strip():
        raise ErrorValidacion("El mensaje no puede estar vacío.")
    if len(mensaje) > LIMITE_MENSAJE:
        raise ErrorValidacion(f"El mensaje es demasiado largo (máximo {LIMITE_MENSAJE} caracteres).")

    origen = _ip_y_mac(datos, "origen", "origen")
    destino = _ip_y_mac(datos, "destino", "destino")
    origen["puerto"] = _entero(
        _objeto(datos, "origen").get("puerto", aplicacion.PUERTO_ORIGEN_POR_DEFECTO),
        "El puerto de origen", 1, 65535,
    )  # fmt: skip
    destino["puerto"] = _entero(
        _objeto(datos, "destino").get("puerto", aplicacion.PROTOCOLOS[protocolo]["puerto_destino"]),
        "El puerto de destino", 1, 65535,
    )  # fmt: skip
    return {
        "protocolo": protocolo,
        "mensaje": mensaje,
        "origen": origen,
        "destino": destino,
        "mtu": _entero(datos.get("mtu", POR_DEFECTO["mtu"]), "La MTU", MTU_MINIMA, MTU_MAXIMA),
        "ttl": _entero(datos.get("ttl", POR_DEFECTO["ttl"]), "El TTL", 1, 255),
    }


def _mensaje_no_cabe(p: dict, espacio: int) -> str:
    """Mensaje de error cuando el paquete no cabe en la MTU (no hay fragmentación IP)."""
    maximo = aplicacion.tamano_maximo_mensaje(p["protocolo"], espacio, p["destino"]["ip"])
    if maximo < 1:
        return (
            f"Con una MTU de {p['mtu']} bytes no cabe ni el encabezado de {p['protocolo']}. "
            "Aumenta la MTU."
        )
    unidad = "bytes" if p["protocolo"] == "HTTP" else "caracteres"
    return (
        f"El mensaje no cabe en una sola trama con MTU {p['mtu']}. Para esta configuración el "
        f"máximo es {maximo} {unidad}. El simulador no fragmenta paquetes IP."
    )


# ===========================================================================
# Emisor
# ===========================================================================
def listar_protocolos() -> dict:
    return {"ok": True, "protocolos": aplicacion.listar_protocolos()}


def simular_envio(datos: object) -> dict:
    """Baja el mensaje por las 5 capas del emisor y devuelve cada capa y la trama final."""
    p = _validar_envio(datos)
    nombre_transporte = aplicacion.PROTOCOLOS[p["protocolo"]]["transporte"]
    id_consulta = random.randint(0, 0xFFFF)  # ID del mensaje DNS (solo se usa con DNS)
    identificacion = random.randint(1, 0xFFFF)  # campo Identificación de IPv4

    # 5-6-7. Aplicación: el mensaje se convierte en un PDU del protocolo (bytes UTF-8)
    capa_app = aplicacion.encapsular(p["protocolo"], p["mensaje"], p["destino"]["ip"], id_consulta)
    # 4. Transporte: puertos + checksum con pseudo-cabecera
    capa_tr = transporte.encapsular(
        nombre_transporte, capa_app.datos, p["origen"]["ip"], p["destino"]["ip"],
        p["origen"]["puerto"], p["destino"]["puerto"],
    )  # fmt: skip
    # 3. Red: direcciones IP, TTL y checksum de cabecera
    capa_red = red.encapsular(
        capa_tr.datos, transporte.PROTOCOLO_IP[nombre_transporte],
        p["origen"]["ip"], p["destino"]["ip"], p["ttl"], identificacion,
    )  # fmt: skip
    if capa_red.bytes_total > p["mtu"]:
        espacio = p["mtu"] - red.LONGITUD_CABECERA - capa_tr.bytes_encabezado
        raise ErrorValidacion(_mensaje_no_cabe(p, espacio))
    # 2. Enlace: MAC, relleno y FCS
    capa_enl = enlace.encapsular(capa_red.datos, p["origen"]["mac"], p["destino"]["mac"], p["mtu"])
    # 1. Física: preámbulo + SFD + bits
    capa_fis = fisica.encapsular(capa_enl.datos)

    return {
        "ok": True,
        "parametros": {
            "protocolo": p["protocolo"],
            "transporte": nombre_transporte,
            "mensaje": p["mensaje"],
            "mensaje_bytes": len(p["mensaje"].encode("utf-8")),
            "origen": p["origen"],
            "destino": p["destino"],
            "mtu": p["mtu"],
            "ttl": p["ttl"],
            "identificacion": identificacion,
        },
        "emisor": {
            "aplicacion": capa_app.a_dict(),
            "transporte": capa_tr.a_dict(),
            "red": [capa_red.a_dict()],
            "enlace": [capa_enl.a_dict()],
            "fisica": [capa_fis.a_dict()],
        },
        "tramas_hex": [bytes_a_hex(capa_enl.datos, separador="", mayusculas=False)],
    }


# ===========================================================================
# Medio y receptor
# ===========================================================================
def _buscar_campo(tabla: list[tuple[int, int, str]], posicion: int) -> str:
    for inicio, fin, nombre in tabla:
        if inicio <= posicion < fin:
            return nombre
    return "?"


def _campo_afectado(trama: bytes, posicion_bit: int) -> str:
    """Dice en qué campo de la trama original cayó el bit (para explicar la corrupción)."""
    byte = posicion_bit // 8
    nombre = enlace.nombre_campo_ethernet(byte, len(trama))
    if nombre:
        return f"Ethernet · {nombre}"
    try:
        paquete = trama[enlace.LONGITUD_CABECERA : -enlace.LONGITUD_FCS]
        desplazamiento = byte - enlace.LONGITUD_CABECERA
        total = struct.unpack("!H", paquete[2:4])[0]
        protocolo = paquete[9]
        if desplazamiento < red.LONGITUD_CABECERA:
            return f"IPv4 · {_buscar_campo(red.CAMPOS_ENCABEZADO, desplazamiento)}"
        if desplazamiento >= total:
            return "Ethernet · Relleno (PAD)"
        interno = desplazamiento - red.LONGITUD_CABECERA
        if protocolo == 6 and interno < 20:
            return f"TCP · {_buscar_campo(transporte.CAMPOS_TCP, interno)}"
        if protocolo == 17 and interno < 8:
            return f"UDP · {_buscar_campo(transporte.CAMPOS_UDP, interno)}"
        return "Datos de aplicación"
    except (struct.error, IndexError):
        return "Payload de Ethernet"


def _registrar(resultado, clave: str, capas: dict, pasos: list[dict]) -> bool:
    """Guarda la capa y los pasos del receptor. Devuelve True si se puede seguir subiendo."""
    if resultado.capa is not None:
        if isinstance(capas[clave], list):
            capas[clave].append(resultado.capa.a_dict())
        else:
            capas[clave] = resultado.capa.a_dict()
    pasos.extend(paso.a_dict() for paso in resultado.pasos)
    return resultado.error is None


def _recibir(bits: str, receptor: dict, protocolo_indicado: str | None, capas: dict, pasos: list[dict]):
    """Sube por las capas del receptor. Devuelve (error, mensaje_recuperado)."""
    res = fisica.desencapsular(bits)
    if not _registrar(res, "fisica", capas, pasos):
        return res.error, None

    res = enlace.desencapsular(res.carga, receptor["mac"])
    if not _registrar(res, "enlace", capas, pasos):
        return res.error, None

    res = red.desencapsular(res.carga, receptor["ip"])
    if not _registrar(res, "red", capas, pasos):
        return res.error, None
    info_red = res.info

    res = transporte.desencapsular(info_red["protocolo"], res.carga, info_red["ip_origen"], info_red["ip_destino"])
    if not _registrar(res, "transporte", capas, pasos):
        return res.error, None

    # El servicio se identifica por el puerto destino (a menos que se indique el protocolo).
    puerto = res.info["puerto_destino"]
    protocolo = protocolo_indicado or aplicacion.protocolo_por_puerto(puerto)
    if protocolo is None:
        detalle = f"El puerto destino {puerto} no corresponde a un servicio conocido (80 = HTTP, 53 = DNS)."
        pasos.append(Paso("aplicacion", "Elegir protocolo de aplicación", "ERROR", detalle).a_dict())
        return ErrorCapa("aplicacion", "APLICACION_DESCONOCIDA", detalle), None
    if aplicacion.PROTOCOLOS[protocolo]["transporte"] != res.info["transporte"]:
        detalle = f"{protocolo} usa {aplicacion.PROTOCOLOS[protocolo]['transporte']}, pero el segmento llegó por {res.info['transporte']}."
        pasos.append(Paso("aplicacion", "Elegir protocolo de aplicación", "ERROR", detalle).a_dict())
        return ErrorCapa("aplicacion", "PROTOCOLO_INCOHERENTE", detalle), None
    origen_del_dato = "indicado por quien llama" if protocolo_indicado else f"puerto destino {puerto}"
    pasos.append(Paso("aplicacion", "Elegir protocolo de aplicación", "OK", f"{protocolo} ({origen_del_dato}).").a_dict())

    res = aplicacion.desencapsular(protocolo, res.carga)
    if not _registrar(res, "aplicacion", capas, pasos):
        return res.error, None
    return None, res.info["mensaje"]


def simular_recepcion(datos: object) -> dict:
    """Simula el medio (con ruido opcional) y sube la trama por las capas del receptor."""
    if not isinstance(datos, dict):
        raise ErrorValidacion("El cuerpo de la petición debe ser un objeto JSON.")
    tramas = datos.get("tramas_hex")
    if not isinstance(tramas, list) or not tramas:
        raise ErrorValidacion("Envía al menos una trama en 'tramas_hex' (texto hexadecimal).")
    if len(tramas) != 1:
        raise ErrorValidacion("El simulador procesa una sola trama por envío (no hay fragmentación IP).")
    trama = hex_a_bytes(tramas[0])

    receptor = _ip_y_mac(datos, "receptor", "receptor")
    protocolo_indicado = datos.get("protocolo")
    if protocolo_indicado is not None:
        if not isinstance(protocolo_indicado, str) or protocolo_indicado.upper() not in aplicacion.PROTOCOLOS:
            raise ErrorValidacion(f"Protocolo no soportado. Disponibles: {', '.join(aplicacion.PROTOCOLOS)}.")
        protocolo_indicado = protocolo_indicado.upper()

    corrupcion = datos.get("corrupcion")
    if corrupcion is not None and not isinstance(corrupcion, dict):
        raise ErrorValidacion("'corrupcion' debe ser un objeto JSON.")
    corrupcion = corrupcion or {}
    activar = corrupcion.get("activar") is True
    bit = None
    if activar:
        _entero(corrupcion.get("trama", 0), "El índice de la trama", 0, len(tramas) - 1)
        if corrupcion.get("bit") is not None:
            bit = _entero(corrupcion["bit"], "La posición del bit", 0, len(trama) * 8 - 1)

    pasos: list[dict] = []
    bit_corrompido = None
    trama_recibida = trama
    if activar:  # el medio introduce ruido: se invierte un bit de la trama
        trama_recibida, posicion = fisica.corromper(trama, bit)
        campo = _campo_afectado(trama, posicion)
        bit_corrompido = {"trama": 0, "posicion": posicion, "byte": posicion // 8, "campo": campo}
        pasos.append(Paso(
            "fisica", "Ruido en el medio (simulado)", "OK",
            f"Se invirtió el bit {posicion} de la trama (byte {posicion // 8}, campo: {campo}).",
        ).a_dict())  # fmt: skip

    bits = fisica.BITS_PREAMBULO_Y_SFD + bytes_a_bits(trama_recibida)
    capas: dict = {"fisica": [], "enlace": [], "red": [], "transporte": None, "aplicacion": None}
    error, mensaje = _recibir(bits, receptor, protocolo_indicado, capas, pasos)

    return {
        "ok": True,
        "entregado": error is None,
        "mensaje_recuperado": mensaje,
        "bit_corrompido": bit_corrompido,
        "receptor": capas,
        "pasos": pasos,
        "error": error.a_dict() if error else None,
    }
