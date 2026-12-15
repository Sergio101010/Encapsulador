"""Utilidades de bajo nivel: checksum de Internet, CRC-32 y conversiones.

Todo lo que se repite en varias capas está aquí para que cada capa quede corta y legible.
"""
from __future__ import annotations

import ipaddress
import random
import re
import struct
import zlib

from .modelos import ErrorValidacion

_PATRON_MAC = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")


# ---------------------------------------------------------------------------
# Checksum de Internet (RFC 1071) y CRC-32
# ---------------------------------------------------------------------------
def suma_internet(datos: bytes) -> int:
    """Suma en complemento a uno de palabras de 16 bits (el acarreo se "pliega" al final).

    Si la cantidad de bytes es impar se completa con un byte 0 (solo para el cálculo).
    """
    if len(datos) % 2:
        datos += b"\x00"
    total = sum(struct.unpack(f"!{len(datos) // 2}H", datos))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum_internet(datos: bytes) -> int:
    """Checksum de Internet: complemento a uno de la suma. Se usa en IPv4, TCP y UDP."""
    return (~suma_internet(datos)) & 0xFFFF


def verificar_checksum(datos: bytes) -> bool:
    """Verifica un bloque que YA incluye su checksum: la suma debe dar 0xFFFF."""
    return suma_internet(datos) == 0xFFFF


def crc32(datos: bytes) -> int:
    """CRC-32 (el mismo polinomio que usa el FCS de Ethernet)."""
    return zlib.crc32(datos) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Direcciones MAC e IPv4
# ---------------------------------------------------------------------------
def normalizar_mac(texto: object) -> str:
    """Valida una MAC (aa:bb:cc:00:00:01 o con guiones) y la devuelve como AA:BB:CC:00:00:01."""
    if not isinstance(texto, str) or not _PATRON_MAC.match(texto.strip()):
        raise ErrorValidacion(
            "La dirección MAC no es válida. Usa el formato AA:BB:CC:00:00:01."
        )
    partes = re.split(r"[:-]", texto.strip())
    return ":".join(p.upper() for p in partes)


def mac_a_bytes(texto: str) -> bytes:
    return bytes.fromhex(normalizar_mac(texto).replace(":", ""))


def bytes_a_mac(datos: bytes) -> str:
    return ":".join(f"{b:02X}" for b in datos)


def normalizar_ip(texto: object) -> str:
    """Valida una dirección IPv4 en notación decimal con puntos."""
    if not isinstance(texto, str):
        raise ErrorValidacion("La dirección IP no es válida. Usa el formato 192.168.1.10.")
    try:
        return str(ipaddress.IPv4Address(texto.strip()))
    except ValueError:
        raise ErrorValidacion(
            "La dirección IP no es una IPv4 válida. Usa el formato 192.168.1.10."
        ) from None


def ip_a_bytes(texto: str) -> bytes:
    return ipaddress.IPv4Address(normalizar_ip(texto)).packed


def bytes_a_ip(datos: bytes) -> str:
    return str(ipaddress.IPv4Address(datos))


# ---------------------------------------------------------------------------
# Hexadecimal y bits
# ---------------------------------------------------------------------------
def bytes_a_hex(datos: bytes, separador: str = " ", mayusculas: bool = True) -> str:
    texto = separador.join(f"{b:02X}" for b in datos)
    return texto if mayusculas else texto.lower()


def hex_a_bytes(texto: object) -> bytes:
    """Convierte texto hexadecimal (con o sin espacios o ':') a bytes."""
    if not isinstance(texto, str):
        raise ErrorValidacion("La trama debe enviarse como texto hexadecimal.")
    limpio = re.sub(r"[\s:]", "", texto)
    if not limpio or len(limpio) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", limpio):
        raise ErrorValidacion(
            "La trama no es hexadecimal válido (debe tener una cantidad par de dígitos 0-9 y A-F)."
        )
    return bytes.fromhex(limpio)


def bytes_a_bits(datos: bytes) -> str:
    return "".join(f"{b:08b}" for b in datos)


def bits_a_bytes(bits: str) -> bytes:
    if len(bits) % 8 or not re.fullmatch(r"[01]*", bits):
        raise ValueError("La cadena de bits debe tener solo 0 y 1 y un largo múltiplo de 8.")
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def invertir_bit(datos: bytes, posicion: int) -> bytes:
    """Invierte un bit (0 ↔ 1). La posición 0 es el bit más significativo del primer byte."""
    if not 0 <= posicion < len(datos) * 8:
        raise ErrorValidacion(
            f"El bit a corromper debe estar entre 0 y {len(datos) * 8 - 1} (la trama mide "
            f"{len(datos) * 8} bits)."
        )
    copia = bytearray(datos)
    copia[posicion // 8] ^= 0x80 >> (posicion % 8)
    return bytes(copia)


def bit_aleatorio(cantidad_bytes: int) -> int:
    """Elige una posición de bit al azar dentro de `cantidad_bytes` bytes."""
    return random.randrange(cantidad_bytes * 8)
