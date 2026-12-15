"""Capa física (OSI 1): la trama se convierte en bits que viajan por el medio.

Antes de la trama se transmiten 7 bytes de preámbulo (0xAA) y 1 byte SFD (0xAB) para que el
receptor se sincronice. Esos 8 bytes NO forman parte de la trama ni del FCS.
"""
from __future__ import annotations

from .modelos import Capa, Desencapsulado, ErrorCapa, Paso, campo_bytes, crear_capa
from .utilidades import bit_aleatorio, bits_a_bytes, bytes_a_bits, invertir_bit

ID = "fisica"
NOMBRE = "Física"
OSI = [1]
DISPOSITIVO = "Medio de transmisión (cable, hub)"
EXPLICACION_TX = (
    "Convierte la trama en bits y los envía por el medio (señales eléctricas, ópticas o de radio). "
    "Antes de la trama transmite el preámbulo y el SFD para sincronizar al receptor."
)
EXPLICACION_RX = (
    "Se sincroniza con el preámbulo, detecta el SFD y reconstruye los bytes de la trama a partir "
    "de los bits recibidos."
)

PREAMBULO = b"\xaa" * 7
SFD = b"\xab"
PREAMBULO_Y_SFD = PREAMBULO + SFD
BITS_PREAMBULO_Y_SFD = bytes_a_bits(PREAMBULO_Y_SFD)


def _describir_bits(bits: str, receptor: bool) -> Capa:
    trama = bits_a_bytes(bits[len(BITS_PREAMBULO_Y_SFD) :])
    campos = [
        campo_bytes("Preámbulo", "7 × 0xAA (10101010)", PREAMBULO, "Patrón alterno 1010... que sincroniza el reloj del receptor."),
        campo_bytes("SFD", "0xAB (10101011)", SFD, "Delimitador de inicio de trama: avisa que el siguiente bit es de la trama."),
        campo_bytes("Bits de la trama", f"{len(trama) * 8} bits ({len(trama)} bytes)", trama, "La trama Ethernet completa convertida en una secuencia de 0 y 1."),
    ]  # fmt: skip
    return crear_capa(
        id=ID, nombre=NOMBRE, osi=OSI, pdu="Bits", dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos, datos=PREAMBULO_Y_SFD + trama,
        bytes_encabezado=len(PREAMBULO_Y_SFD), bits=bits,
    )  # fmt: skip


def encapsular(trama: bytes) -> Capa:
    """Antepone preámbulo y SFD a la trama y la convierte en una cadena de bits."""
    return _describir_bits(BITS_PREAMBULO_Y_SFD + bytes_a_bits(trama), receptor=False)


def corromper(trama: bytes, posicion: int | None = None) -> tuple[bytes, int]:
    """Simula ruido en el medio: invierte UN bit de la trama (al azar si no se indica cuál).

    Devuelve la trama dañada y la posición del bit invertido (0 = primer bit de la trama).
    """
    if posicion is None:
        posicion = bit_aleatorio(len(trama))
    return invertir_bit(trama, posicion), posicion


def desencapsular(bits: str) -> Desencapsulado:
    """Sincroniza con preámbulo + SFD y reconstruye los bytes de la trama (en `carga`)."""
    pasos: list[Paso] = []
    largo = len(BITS_PREAMBULO_Y_SFD)
    if bits[:largo] != BITS_PREAMBULO_Y_SFD:
        pasos.append(Paso(ID, "Detectar preámbulo y SFD", "ERROR", "No se encontró el preámbulo 10101010 ×7 seguido del SFD 10101011."))
        return Desencapsulado(None, b"", pasos, ErrorCapa(ID, "SINCRONIZACION_FALLIDA", "El receptor no pudo sincronizarse con el preámbulo."))
    pasos.append(Paso(ID, "Detectar preámbulo y SFD", "OK", "7 bytes 0xAA + SFD 0xAB: el receptor se sincronizó."))
    cuerpo = bits[largo:]
    if len(cuerpo) == 0 or len(cuerpo) % 8:
        pasos.append(Paso(ID, "Reconstruir bytes", "ERROR", f"Llegaron {len(cuerpo)} bits; no forman bytes completos."))
        return Desencapsulado(None, b"", pasos, ErrorCapa(ID, "BITS_INCOMPLETOS", "La cantidad de bits recibidos no forma bytes completos."))
    capa = _describir_bits(bits, receptor=True)
    pasos.append(Paso(ID, "Reconstruir bytes", "OK", f"{len(cuerpo)} bits → {len(cuerpo) // 8} bytes de trama."))
    return Desencapsulado(capa, bits_a_bytes(cuerpo), pasos)
