"""Capa de enlace de datos (OSI 2): trama Ethernet II (IEEE 802.3).

Estructura de la trama (sin preámbulo):
  MAC destino (6) | MAC origen (6) | EtherType (2) | Payload (46 a 1500) | FCS (4)
Si el paquete IP mide menos de 46 bytes se rellena con ceros hasta 46 (trama mínima de 64 bytes).
El FCS es un CRC-32 calculado sobre todo lo anterior. Ethernet lo transmite empezando por el byte
menos significativo, por eso en la trama los 4 bytes quedan en orden "little-endian" (así lo
espera Wireshark y cualquier tarjeta de red real).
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
from .utilidades import bytes_a_mac, crc32, mac_a_bytes, normalizar_mac

ID = "enlace"
NOMBRE = "Enlace de datos (Ethernet)"
OSI = [2]
DISPOSITIVO = "Switch"
EXPLICACION_TX = (
    "Agrega las direcciones MAC (físicas) de origen y destino para la entrega dentro de la red "
    "local, rellena la trama si es muy corta y cierra con el FCS, un CRC-32 que detecta errores "
    "de transmisión. Los switches leen la MAC destino para reenviar la trama."
)
EXPLICACION_RX = (
    "Recalcula el FCS para detectar errores de transmisión, comprueba el tipo de protocolo y que "
    "la MAC destino sea la de este equipo (o broadcast), y entrega el payload al nivel de red."
)

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
ETHERTYPE_IPV4 = 0x0800
MAC_BROADCAST = "FF:FF:FF:FF:FF:FF"
LONGITUD_CABECERA = 14
LONGITUD_FCS = 4
PAYLOAD_MINIMO = 46
TRAMA_MINIMA = 64  # 14 + 46 + 4
TRAMA_MAXIMA = 1518  # 14 + 1500 + 4


def fcs_en_cable(sin_fcs: bytes) -> bytes:
    """Los 4 bytes del FCS tal como viajan en el cable: el CRC-32 con el byte menos significativo primero."""
    return struct.pack("<I", crc32(sin_fcs))


def nombre_campo_ethernet(byte: int, longitud_trama: int) -> str | None:
    """Nombre del campo Ethernet que contiene ese byte (None si cae en el payload)."""
    if byte < 6:
        return "MAC destino"
    if byte < 12:
        return "MAC origen"
    if byte < 14:
        return "EtherType"
    if byte >= longitud_trama - LONGITUD_FCS:
        return "FCS"
    return None


def _describir_trama(trama: bytes, relleno: int, receptor: bool, estado_fcs: str | None = None) -> Capa:
    """Describe una trama ya construida (o ya recibida) en campos."""
    destino, origen = trama[0:6], trama[6:12]
    (tipo,) = struct.unpack("!H", trama[12:14])
    payload, fcs = trama[14:-4], struct.unpack("!I", trama[-4:])[0]
    texto_destino = bytes_a_mac(destino) + (" (broadcast)" if bytes_a_mac(destino) == MAC_BROADCAST else "")
    campos = [
        campo_bytes("MAC destino", texto_destino, destino, "Dirección física del equipo que debe recibir la trama."),
        campo_bytes("MAC origen", bytes_a_mac(origen), origen, "Dirección física de la tarjeta de red que envía."),
        campo_entero("EtherType", f"0x{tipo:04X} ({ETHERTYPES.get(tipo, 'desconocido')})", tipo, 16, "Indica qué protocolo viaja en el payload: 0x0800 = IPv4."),
    ]  # fmt: skip
    if relleno:
        campos.append(campo_bytes("Payload (paquete IP)", f"{len(payload) - relleno} bytes", payload[:-relleno], "El paquete IP que entrega la capa de red."))
        campos.append(campo_bytes("Relleno (PAD)", f"{relleno} bytes de ceros", payload[-relleno:], "Ceros agregados para llegar al payload mínimo de 46 bytes."))
    else:
        etiqueta = "Payload (paquete IP + posible relleno)" if receptor else "Payload (paquete IP)"
        campos.append(campo_bytes(etiqueta, f"{len(payload)} bytes", payload, "Contenido de la trama; la capa de red usa su longitud total para separar el relleno."))
    texto_fcs = f"0x{fcs:08X}" + (f" ({estado_fcs})" if estado_fcs else "")
    campos.append(campo_entero("FCS (CRC-32)", texto_fcs, fcs, 32, "Secuencia de verificación: CRC-32 de MAC destino a payload."))
    return crear_capa(
        id=ID, nombre=NOMBRE, osi=OSI, pdu="Trama", dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos, datos=trama, bytes_encabezado=LONGITUD_CABECERA,
        bytes_cola=LONGITUD_FCS, bytes_relleno=relleno,
    )  # fmt: skip


def encapsular(paquete: bytes, mac_origen: str, mac_destino: str, mtu: int = 1500) -> Capa:
    """Construye la trama Ethernet: cabecera + payload (con relleno si hace falta) + FCS."""
    if len(paquete) > mtu:
        raise ErrorValidacion(f"El paquete IP mide {len(paquete)} bytes y supera la MTU de {mtu}.")
    relleno = max(0, PAYLOAD_MINIMO - len(paquete))
    sin_fcs = (
        mac_a_bytes(mac_destino) + mac_a_bytes(mac_origen)
        + struct.pack("!H", ETHERTYPE_IPV4) + paquete + b"\x00" * relleno
    )  # fmt: skip
    trama = sin_fcs + fcs_en_cable(sin_fcs)
    return _describir_trama(trama, relleno, receptor=False)


def desencapsular(trama: bytes, mac_receptor: str) -> Desencapsulado:
    """Valida la trama recibida. El payload (con posible relleno) queda en `carga`."""
    pasos: list[Paso] = []

    def fallar(codigo: str, accion: str, detalle: str, mensaje: str, capa: Capa | None = None) -> Desencapsulado:
        pasos.append(Paso(ID, accion, "ERROR", detalle))
        return Desencapsulado(capa, b"", pasos, ErrorCapa(ID, codigo, mensaje))

    if len(trama) < TRAMA_MINIMA:
        return fallar("TRAMA_CORTA", "Verificar tamaño de la trama", f"La trama mide {len(trama)} bytes y el mínimo es {TRAMA_MINIMA}.", "Trama demasiado corta (runt): se descarta.")
    if len(trama) > TRAMA_MAXIMA:
        return fallar("TRAMA_LARGA", "Verificar tamaño de la trama", f"La trama mide {len(trama)} bytes y el máximo es {TRAMA_MAXIMA}.", "Trama demasiado larga: se descarta.")
    pasos.append(Paso(ID, "Verificar tamaño de la trama", "OK", f"{len(trama)} bytes (entre {TRAMA_MINIMA} y {TRAMA_MAXIMA})."))

    # Se compara byte a byte, en el orden en que viajan. Para mostrarlos se leen como aparecen en el
    # volcado hexadecimal (primer byte = dígitos de la izquierda).
    recibido, calculado = trama[-4:], fcs_en_cable(trama[:-4])
    if recibido != calculado:
        return fallar(
            "FCS_INVALIDO", "Verificar FCS (CRC-32)",
            f"FCS recibido 0x{recibido.hex().upper()} ≠ calculado 0x{calculado.hex().upper()}.",
            "El FCS no coincide: la trama se dañó en el medio y se descarta.",
            _describir_trama(trama, 0, True, "incorrecto"),
        )  # fmt: skip
    pasos.append(Paso(ID, "Verificar FCS (CRC-32)", "OK", f"FCS 0x{recibido.hex().upper()} correcto."))

    capa = _describir_trama(trama, 0, True, "correcto")
    (tipo,) = struct.unpack("!H", trama[12:14])
    if tipo != ETHERTYPE_IPV4:
        return fallar("ETHERTYPE_NO_SOPORTADO", "Verificar EtherType", f"EtherType 0x{tipo:04X} ({ETHERTYPES.get(tipo, 'desconocido')}): solo se soporta IPv4 (0x0800).", "El tipo de protocolo de la trama no está soportado.", capa)
    pasos.append(Paso(ID, "Verificar EtherType", "OK", "0x0800 (IPv4)."))

    destino = bytes_a_mac(trama[0:6])
    if destino not in (normalizar_mac(mac_receptor), MAC_BROADCAST):
        return fallar("MAC_DESTINO_AJENA", "Verificar MAC destino", f"La trama va para {destino} y este equipo es {normalizar_mac(mac_receptor)}.", "La trama no era para esta tarjeta de red y se descarta.", capa)
    pasos.append(Paso(ID, "Verificar MAC destino", "OK", f"{destino} corresponde a este equipo."))

    info = {"ethertype": tipo, "mac_origen": bytes_a_mac(trama[6:12]), "mac_destino": destino}
    return Desencapsulado(capa, trama[LONGITUD_CABECERA:-LONGITUD_FCS], pasos, None, info)
