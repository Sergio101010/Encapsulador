"""Modelos de datos compartidos por todas las capas del simulador.

Aquí viven:
- ErrorValidacion: error por datos de entrada inválidos (la API responde 400).
- Campo y Capa: lo que cada capa "muestra" (campos del encabezado, tamaños, hex...).
- Paso, ErrorCapa y Desencapsulado: resultado de desencapsular una capa en el receptor.

Este módulo no importa ningún otro módulo del proyecto (así evitamos ciclos).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Los campos largos (por ejemplo, los datos de aplicación) se muestran recortados
# en su columna "hex"; el volcado completo está en Capa.hex.
MAX_BYTES_HEX_CAMPO = 32


class ErrorValidacion(ValueError):
    """Dato de entrada inválido. La API lo responde con HTTP 400 y este mensaje."""


@dataclass
class Campo:
    """Un campo de un encabezado (o de la carga) de una capa."""

    nombre: str
    valor: str  # valor legible: "64", "192.168.1.10", "PSH, ACK"...
    hex: str  # bytes en hexadecimal, separados por espacios
    bits: str | None  # cadena de 0 y 1 (solo si el campo mide 64 bits o menos)
    tamano_bits: int
    descripcion: str  # explicación didáctica de una línea


@dataclass
class Capa:
    """Lo que una capa produce (emisor) o interpreta (receptor)."""

    id: str  # aplicacion | transporte | red | enlace | fisica
    nombre: str
    osi: list[int]  # capas OSI equivalentes
    pdu: str  # Datos / Segmento / Datagrama / Paquete / Trama / Bits
    dispositivo: str  # equipo típico que trabaja en esta capa
    explicacion: str  # "qué hace esta capa"
    campos: list[Campo]
    bytes_encabezado: int
    bytes_cola: int
    bytes_carga: int
    bytes_total: int
    hex: str  # volcado hexadecimal del PDU completo
    bytes_relleno: int = 0
    bits: str | None = None  # solo la capa física: cadena de bits para la animación
    # PDU completo en bytes. Lo usa la capa siguiente; NO se envía en el JSON.
    datos: bytes = field(default=b"", repr=False)

    def a_dict(self) -> dict:
        """Convierte la capa a un diccionario listo para JSON."""
        resultado = asdict(self)
        resultado.pop("datos")
        return resultado


@dataclass
class Paso:
    """Una verificación hecha por una capa del receptor (se muestra en el registro)."""

    capa: str
    accion: str
    resultado: str  # "OK" o "ERROR"
    detalle: str

    def a_dict(self) -> dict:
        return asdict(self)


@dataclass
class ErrorCapa:
    """Motivo por el que una capa descartó lo recibido."""

    capa: str
    codigo: str
    mensaje: str

    def a_dict(self) -> dict:
        return asdict(self)


@dataclass
class Desencapsulado:
    """Resultado de desencapsular una capa en el receptor."""

    capa: Capa | None  # None si ni siquiera se pudo leer el encabezado
    carga: bytes  # lo que se entrega a la capa de arriba
    pasos: list[Paso]
    error: ErrorCapa | None = None
    info: dict = field(default_factory=dict)  # datos útiles para la capa siguiente


# ---------------------------------------------------------------------------
# Constructores auxiliares
# ---------------------------------------------------------------------------
def _hex_corto(datos: bytes) -> str:
    texto = " ".join(f"{b:02X}" for b in datos[:MAX_BYTES_HEX_CAMPO])
    return texto + (" …" if len(datos) > MAX_BYTES_HEX_CAMPO else "")


def campo_bytes(nombre: str, valor: object, datos: bytes, descripcion: str) -> Campo:
    """Campo que ocupa bytes completos (MAC, IP, texto, datos...)."""
    tamano = len(datos) * 8
    bits = "".join(f"{b:08b}" for b in datos) if tamano <= 64 else None
    return Campo(nombre, str(valor), _hex_corto(datos), bits, tamano, descripcion)


def campo_entero(
    nombre: str, valor: object, entero: int, tamano_bits: int, descripcion: str
) -> Campo:
    """Campo numérico de cualquier tamaño en bits (sirve para campos de 3, 4 o 13 bits)."""
    digitos = (tamano_bits + 3) // 4
    texto = f"{entero:0{digitos}X}"
    if tamano_bits % 8 == 0:
        texto = " ".join(texto[i : i + 2] for i in range(0, len(texto), 2))
    bits = f"{entero:0{tamano_bits}b}" if tamano_bits <= 64 else None
    return Campo(nombre, str(valor), texto, bits, tamano_bits, descripcion)


def crear_capa(
    *,
    id: str,
    nombre: str,
    osi: list[int],
    pdu: str,
    dispositivo: str,
    explicacion: str,
    campos: list[Campo],
    datos: bytes,
    bytes_encabezado: int,
    bytes_cola: int = 0,
    bytes_relleno: int = 0,
    bits: str | None = None,
) -> Capa:
    """Arma una Capa calculando los tamaños y el volcado hexadecimal a partir de `datos`."""
    return Capa(
        id=id,
        nombre=nombre,
        osi=osi,
        pdu=pdu,
        dispositivo=dispositivo,
        explicacion=explicacion,
        campos=campos,
        bytes_encabezado=bytes_encabezado,
        bytes_cola=bytes_cola,
        bytes_carga=len(datos) - bytes_encabezado - bytes_cola - bytes_relleno,
        bytes_total=len(datos),
        hex=" ".join(f"{b:02X}" for b in datos),
        bytes_relleno=bytes_relleno,
        bits=bits,
        datos=datos,
    )
