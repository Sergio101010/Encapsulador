"""Modo Wireshark: valida la petición, aplica el bit corrompido, disecciona y arma el archivo .pcap.

La lógica de lectura de bytes vive en `servicios/disector.py`; aquí solo está lo que rodea a la API.
"""
from __future__ import annotations

import struct
import time

from capas.modelos import ErrorValidacion
from capas.utilidades import hex_a_bytes, invertir_bit
from servicios import disector

MAX_TRAMAS = 50
MIN_BYTES_TRAMA = 14  # menos que un encabezado Ethernet no es una trama
MAX_BYTES_TRAMA = 65_535
SEPARACION_ENTRE_TRAMAS_US = 100  # tiempo didáctico entre una trama y la siguiente (0,0001 s)

# Cabecera global de un archivo pcap clásico (24 bytes), en little-endian:
# magic, versión 2.4, zona horaria 0, precisión 0, snaplen 65535, tipo de enlace 1 (Ethernet).
CABECERA_PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1)


def _leer_peticion(datos: object) -> tuple[list[bytes], bool, int | None, int]:
    """Valida el cuerpo de la petición. Devuelve (tramas, incluir_fcs, bit, índice de la trama dañada)."""
    if not isinstance(datos, dict):
        raise ErrorValidacion("El cuerpo de la petición debe ser un objeto JSON.")

    brutas = datos.get("tramas_hex")
    if not isinstance(brutas, list) or not brutas:
        raise ErrorValidacion("Envía al menos una trama en 'tramas_hex' (texto hexadecimal).")
    if len(brutas) > MAX_TRAMAS:
        raise ErrorValidacion(f"Se pueden capturar como máximo {MAX_TRAMAS} tramas a la vez.")
    tramas = [hex_a_bytes(texto) for texto in brutas]
    for indice, trama in enumerate(tramas, start=1):
        if not MIN_BYTES_TRAMA <= len(trama) <= MAX_BYTES_TRAMA:
            raise ErrorValidacion(
                f"La trama {indice} mide {len(trama)} bytes; debe medir entre {MIN_BYTES_TRAMA} "
                f"(un encabezado Ethernet) y {MAX_BYTES_TRAMA}."
            )

    incluir_fcs = datos.get("incluir_fcs", False)
    if not isinstance(incluir_fcs, bool):
        raise ErrorValidacion("'incluir_fcs' debe ser verdadero o falso.")

    bit = datos.get("bit_corrompido")
    if bit is not None and (isinstance(bit, bool) or not isinstance(bit, int)):
        raise ErrorValidacion("'bit_corrompido' debe ser la posición del bit (un número entero) o null.")
    indice_danado = datos.get("trama_corrompida", 0)
    if isinstance(indice_danado, bool) or not isinstance(indice_danado, int) or not 0 <= indice_danado < len(tramas):
        raise ErrorValidacion(f"'trama_corrompida' debe ser un número entre 0 y {len(tramas) - 1}.")
    return tramas, incluir_fcs, bit, indice_danado


def _tramas_recibidas(tramas: list[bytes], bit: int | None, indice: int) -> list[bytes]:
    """Aplica el ruido del medio: invierte el bit indicado en la trama indicada."""
    if bit is None:
        return tramas
    recibidas = list(tramas)
    recibidas[indice] = invertir_bit(tramas[indice], bit)  # valida que el bit esté dentro de la trama
    return recibidas


def capturar(datos: object) -> dict:
    """Disecciona las tramas como lo haría Wireshark. Cada paquete trae su fila, su árbol y su hex."""
    tramas, incluir_fcs, bit, indice_danado = _leer_peticion(datos)
    recibidas = _tramas_recibidas(tramas, bit, indice_danado)
    paquetes = [
        disector.disecar(
            trama, incluir_fcs, numero=indice + 1, tiempo=indice * SEPARACION_ENTRE_TRAMAS_US / 1_000_000,
            corrompida=bit is not None and indice == indice_danado,
        )  # fmt: skip
        for indice, trama in enumerate(recibidas)
    ]
    return {"ok": True, "incluir_fcs": incluir_fcs, "paquetes": paquetes}


def construir_pcap(paquetes: list[bytes], inicio: float | None = None) -> bytes:
    """Arma un archivo pcap clásico: cabecera global + (cabecera de registro + bytes) por paquete."""
    microsegundos = int((time.time() if inicio is None else inicio) * 1_000_000)
    salida = bytearray(CABECERA_PCAP)
    for indice, paquete in enumerate(paquetes):
        instante = microsegundos + indice * SEPARACION_ENTRE_TRAMAS_US
        salida += struct.pack("<IIII", instante // 1_000_000, instante % 1_000_000, len(paquete), len(paquete))
        salida += paquete
    return bytes(salida)


def exportar_pcap(datos: object, inicio: float | None = None) -> bytes:
    """El mismo contenido que muestra `capturar`, pero como archivo .pcap para abrir en Wireshark."""
    tramas, incluir_fcs, bit, indice_danado = _leer_peticion(datos)
    recibidas = _tramas_recibidas(tramas, bit, indice_danado)
    return construir_pcap([disector.bytes_capturados(trama, incluir_fcs) for trama in recibidas], inicio)
