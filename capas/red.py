"""Capa de red / Internet (OSI 3): IPv4 de 20 bytes (sin opciones).

Es la capa que direcciona de extremo a extremo con IP origen y destino, y la que usan los
routers para decidir por dónde enviar cada paquete.
"""
from __future__ import annotations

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
from .transporte import NOMBRE_POR_PROTOCOLO_IP
from .utilidades import bytes_a_ip, checksum_internet, ip_a_bytes, verificar_checksum

ID = "red"
NOMBRE = "Internet / Red"
OSI = [3]
DISPOSITIVO = "Router"
EXPLICACION_TX = (
    "Agrega las direcciones IP de origen y destino para que el paquete pueda cruzar varias redes. "
    "Los routers leen este encabezado para decidir por dónde reenviarlo y restan 1 al TTL en "
    "cada salto."
)
EXPLICACION_RX = (
    "Verifica el checksum del encabezado, comprueba que el paquete sea para esta IP, descarta el "
    "relleno que Ethernet pudo agregar (usando la longitud total) y entrega el segmento al "
    "transporte."
)

TTL_POR_DEFECTO = 64
LONGITUD_CABECERA = 20
IP_BROADCAST = "255.255.255.255"

# (byte inicial, byte final, nombre): sirve para decir en qué campo cayó un bit corrompido
CAMPOS_ENCABEZADO = [
    (0, 1, "Versión + IHL"), (1, 2, "DSCP/ECN"), (2, 4, "Longitud total"),
    (4, 6, "Identificación"), (6, 8, "Banderas + Desplazamiento"), (8, 9, "TTL"),
    (9, 10, "Protocolo"), (10, 12, "Checksum de cabecera"), (12, 16, "IP origen"),
    (16, 20, "IP destino"),
]  # fmt: skip


def _describir_ipv4(cabecera: bytes, carga: bytes, receptor: bool, estado_checksum: str | None = None) -> Capa:
    """Describe un paquete IPv4 a partir de sus 20 bytes de encabezado y su carga."""
    (version_ihl, dscp, total, ident, banderas_desp, ttl, protocolo, checksum, origen, destino) = struct.unpack(
        "!BBHHHBBH4s4s", cabecera
    )
    version, ihl = version_ihl >> 4, version_ihl & 0x0F
    banderas, desplazamiento = banderas_desp >> 13, banderas_desp & 0x1FFF
    texto_banderas = f"DF={(banderas >> 1) & 1}, MF={banderas & 1}"
    nombre_protocolo = NOMBRE_POR_PROTOCOLO_IP.get(protocolo, "otro")
    texto_checksum = f"0x{checksum:04X}" + (f" ({estado_checksum})" if estado_checksum else "")
    campos = [
        campo_entero("Versión", version, version, 4, "Versión del protocolo IP (4 = IPv4)."),
        campo_entero("IHL", f"{ihl} ({ihl * 4} bytes)", ihl, 4, "Largo del encabezado en palabras de 4 bytes."),
        campo_entero("DSCP/ECN", dscp, dscp, 8, "Prioridad del tráfico y notificación de congestión (0 aquí)."),
        campo_entero("Longitud total", f"{total} bytes", total, 16, "Encabezado + datos. Permite descartar el relleno de Ethernet."),
        campo_entero("Identificación", ident, ident, 16, "Identifica el paquete original (sirve para reensamblar fragmentos)."),
        campo_entero("Banderas", texto_banderas, banderas, 3, "DF = no fragmentar, MF = hay más fragmentos."),
        campo_entero("Desplazamiento", desplazamiento, desplazamiento, 13, "Posición del fragmento, en bloques de 8 bytes."),
        campo_entero("TTL", ttl, ttl, 8, "Tiempo de vida: cada router resta 1; al llegar a 0 se descarta."),
        campo_entero("Protocolo", f"{protocolo} ({nombre_protocolo})", protocolo, 8, "Protocolo de la carga: 6 = TCP, 17 = UDP."),
        campo_entero("Checksum de cabecera", texto_checksum, checksum, 16, "Detecta errores en el encabezado IP (no en los datos)."),
        campo_bytes("IP origen", bytes_a_ip(origen), origen, "Dirección del equipo que envía."),
        campo_bytes("IP destino", bytes_a_ip(destino), destino, "Dirección del equipo al que va dirigido."),
        campo_bytes("Carga (segmento)", f"{len(carga)} bytes", carga, "Segmento TCP/UDP que entrega la capa de transporte."),
    ]  # fmt: skip
    return crear_capa(
        id=ID, nombre=NOMBRE, osi=OSI, pdu="Paquete", dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos, datos=cabecera + carga, bytes_encabezado=LONGITUD_CABECERA,
    )  # fmt: skip


def encapsular(
    segmento: bytes,
    protocolo: int,
    ip_origen: str,
    ip_destino: str,
    ttl: int = TTL_POR_DEFECTO,
    identificacion: int = 0,
    no_fragmentar: bool = False,
) -> Capa:
    """Agrega el encabezado IPv4 al segmento de transporte y calcula su checksum."""
    total = LONGITUD_CABECERA + len(segmento)
    if total > 0xFFFF:
        raise ErrorValidacion("El paquete IP no puede superar 65535 bytes.")
    banderas = 0b010 if no_fragmentar else 0
    sin_checksum = struct.pack(
        "!BBHHHBBH4s4s", (4 << 4) | 5, 0, total, identificacion, banderas << 13,
        ttl, protocolo, 0, ip_a_bytes(ip_origen), ip_a_bytes(ip_destino),
    )  # fmt: skip
    checksum = checksum_internet(sin_checksum)  # se calcula con el campo en 0
    cabecera = sin_checksum[:10] + struct.pack("!H", checksum) + sin_checksum[12:]
    return _describir_ipv4(cabecera, segmento, receptor=False)


def desencapsular(paquete: bytes, ip_receptor: str) -> Desencapsulado:
    """Valida el paquete IPv4 recibido (puede traer relleno de Ethernet al final).

    Entrega el segmento en `carga`; en `info` deja el protocolo y las IP para el transporte.
    """
    pasos: list[Paso] = []

    def fallar(codigo: str, accion: str, detalle: str, mensaje: str, capa: Capa | None = None) -> Desencapsulado:
        pasos.append(Paso(ID, accion, "ERROR", detalle))
        return Desencapsulado(capa, b"", pasos, ErrorCapa(ID, codigo, mensaje))

    if len(paquete) < LONGITUD_CABECERA:
        return fallar("CABECERA_IP_CORTA", "Leer encabezado IPv4", f"Llegaron {len(paquete)} bytes; el encabezado IPv4 mide 20.", "El paquete es más corto que un encabezado IPv4.")

    cabecera = paquete[:LONGITUD_CABECERA]
    version_ihl, _, total, _, banderas_desp, _, protocolo, checksum = struct.unpack("!BBHHHBBH", cabecera[:12])
    version, ihl = version_ihl >> 4, version_ihl & 0x0F
    # Para mostrar la capa aunque falle, se describe con la carga que haya (recortada a lo posible).
    carga_visible = paquete[LONGITUD_CABECERA : max(LONGITUD_CABECERA, min(total, len(paquete)))]

    def capa_con(estado: str | None) -> Capa:
        return _describir_ipv4(cabecera, carga_visible, True, estado)

    if version != 4:
        return fallar("VERSION_INVALIDA", "Verificar versión e IHL", f"La versión es {version}; este simulador solo entiende IPv4.", "La versión IP no es 4.", capa_con(None))
    if ihl != 5:
        return fallar("IHL_NO_SOPORTADO", "Verificar versión e IHL", f"IHL = {ihl}: este simulador solo admite encabezados de 20 bytes (sin opciones).", "Las opciones IP no están soportadas.", capa_con(None))
    pasos.append(Paso(ID, "Verificar versión e IHL", "OK", "Versión 4, IHL 5 (encabezado de 20 bytes)."))

    if not verificar_checksum(cabecera):
        sin_checksum = cabecera[:10] + b"\x00\x00" + cabecera[12:]
        esperado = checksum_internet(sin_checksum)
        return fallar("CHECKSUM_IP_INVALIDO", "Verificar checksum de cabecera", f"Checksum recibido 0x{checksum:04X} ≠ calculado 0x{esperado:04X}.", "El checksum del encabezado IP no coincide: el paquete llegó dañado y se descarta.", capa_con("incorrecto"))
    pasos.append(Paso(ID, "Verificar checksum de cabecera", "OK", f"Checksum 0x{checksum:04X} correcto (el encabezado suma 0xFFFF)."))

    if total < LONGITUD_CABECERA or total > len(paquete):
        return fallar("LONGITUD_TOTAL_INVALIDA", "Verificar longitud total", f"Longitud total = {total} bytes y llegaron {len(paquete)}.", "La longitud total del paquete IP es inválida.", capa_con("correcto"))
    relleno = len(paquete) - total
    detalle = f"Longitud total = {total} bytes; se descartan {relleno} bytes de relleno de Ethernet." if relleno else f"Longitud total = {total} bytes; no hay relleno."
    pasos.append(Paso(ID, "Verificar longitud total y descartar relleno", "OK", detalle))
    carga = paquete[LONGITUD_CABECERA:total]

    ip_origen, ip_destino = bytes_a_ip(cabecera[12:16]), bytes_a_ip(cabecera[16:20])
    if ip_destino not in (ip_receptor, IP_BROADCAST):
        return fallar("IP_DESTINO_AJENA", "Verificar IP destino", f"El paquete va para {ip_destino} y este equipo es {ip_receptor}.", "El paquete no era para esta dirección IP y se descarta.", _describir_ipv4(cabecera, carga, True, "correcto"))
    pasos.append(Paso(ID, "Verificar IP destino", "OK", f"{ip_destino} corresponde a este equipo."))

    es_fragmento = bool(banderas_desp & 0x2000) or bool(banderas_desp & 0x1FFF)  # MF=1 o desplazamiento ≠ 0
    if es_fragmento:
        return fallar("FRAGMENTO_NO_SOPORTADO", "Verificar fragmentación", "El paquete es un fragmento (MF=1 o desplazamiento ≠ 0).", "El simulador no admite paquetes IP fragmentados.", _describir_ipv4(cabecera, carga, True, "correcto"))

    nombre = NOMBRE_POR_PROTOCOLO_IP.get(protocolo)
    if nombre is None:
        return fallar("PROTOCOLO_NO_SOPORTADO", "Identificar protocolo de la carga", f"El protocolo {protocolo} no es TCP (6) ni UDP (17).", "Solo se soportan TCP y UDP.", _describir_ipv4(cabecera, carga, True, "correcto"))
    pasos.append(Paso(ID, "Identificar protocolo de la carga", "OK", f"Protocolo {protocolo} ({nombre})."))

    info = {"protocolo": protocolo, "ip_origen": ip_origen, "ip_destino": ip_destino}
    return Desencapsulado(_describir_ipv4(cabecera, carga, True, "correcto"), carga, pasos, None, info)
