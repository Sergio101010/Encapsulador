"""Capa de transporte (OSI 4): TCP y UDP.

- TCP: 20 bytes de encabezado (sin opciones). Los datos viajan con las banderas PSH+ACK.
- UDP: 8 bytes de encabezado.
El checksum de ambos se calcula sobre una "pseudo-cabecera" con las IP y el protocolo, para que
el receptor detecte también segmentos entregados al equipo equivocado.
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
from .utilidades import checksum_internet, ip_a_bytes, verificar_checksum

ID = "transporte"
NOMBRE = "Transporte"
OSI = [4]
DISPOSITIVO = "Host (equipo final)"
EXPLICACION_TX = (
    "Identifica el servicio de destino mediante puertos y agrega control: TCP numera los bytes "
    "(secuencia/ACK) para una entrega confiable; UDP es más simple y no ofrece garantías. Ambos "
    "protegen el segmento con un checksum."
)
EXPLICACION_RX = (
    "Verifica el checksum del segmento, lee los puertos para saber a qué servicio entregar y "
    "pasa los datos a la capa de aplicación."
)

PROTOCOLO_IP = {"TCP": 6, "UDP": 17}  # valor del campo "Protocolo" de IPv4
NOMBRE_POR_PROTOCOLO_IP = {6: "TCP", 17: "UDP"}
BANDERAS_TCP = [
    ("CWR", 0x80), ("ECE", 0x40), ("URG", 0x20), ("ACK", 0x10),
    ("PSH", 0x08), ("RST", 0x04), ("SYN", 0x02), ("FIN", 0x01),
]  # fmt: skip
VENTANA_POR_DEFECTO = 8192
SEQ_POR_DEFECTO = 1001  # valores didácticos: como quedarían tras un handshake con ISN 1000 y 5000
ACK_POR_DEFECTO = 5001

# (byte inicial, byte final, nombre): sirve para decir en qué campo cayó un bit corrompido
CAMPOS_TCP = [
    (0, 2, "Puerto origen"), (2, 4, "Puerto destino"), (4, 8, "Número de secuencia"),
    (8, 12, "Número de ACK"), (12, 13, "Data offset + reservado"), (13, 14, "Banderas"),
    (14, 16, "Ventana"), (16, 18, "Checksum"), (18, 20, "Puntero urgente"),
]  # fmt: skip
CAMPOS_UDP = [
    (0, 2, "Puerto origen"), (2, 4, "Puerto destino"), (4, 6, "Longitud"), (6, 8, "Checksum"),
]  # fmt: skip


def _pseudo_cabecera(ip_origen: str, ip_destino: str, protocolo: int, longitud: int) -> bytes:
    """IP origen + IP destino + 0 + protocolo + longitud del segmento (12 bytes)."""
    return ip_a_bytes(ip_origen) + ip_a_bytes(ip_destino) + struct.pack("!BBH", 0, protocolo, longitud)


def _nombres_banderas(valor: int) -> str:
    activas = [nombre for nombre, mascara in BANDERAS_TCP if valor & mascara]
    return ", ".join(activas) if activas else "ninguna"


def _texto_checksum(valor: int, estado: str | None) -> str:
    return f"0x{valor:04X}" + (f" ({estado})" if estado else "")


# ===========================================================================
# Descripción de segmentos (sirve para el emisor y para el receptor)
# ===========================================================================
def _describir_tcp(segmento: bytes, receptor: bool, estado_checksum: str | None = None) -> Capa:
    (puerto_o, puerto_d, seq, ack, desplazamiento, banderas, ventana, checksum, urgente) = struct.unpack(
        "!HHIIBBHHH", segmento[:20]
    )
    longitud_cabecera = (desplazamiento >> 4) * 4
    campos = [
        campo_entero("Puerto origen", puerto_o, puerto_o, 16, "Puerto del programa que envía (efímero en el cliente)."),
        campo_entero("Puerto destino", puerto_d, puerto_d, 16, "Puerto del servicio de destino (80 = HTTP)."),
        campo_entero("Número de secuencia", seq, seq, 32, "Posición del primer byte de datos de este segmento en el flujo."),
        campo_entero("Número de ACK", ack, ack, 32, "Siguiente byte que el emisor espera recibir del otro extremo."),
        campo_entero("Data offset", f"{desplazamiento >> 4} ({longitud_cabecera} bytes)", desplazamiento >> 4, 4, "Largo del encabezado en palabras de 4 bytes."),
        campo_entero("Reservado", desplazamiento & 0x0F, desplazamiento & 0x0F, 4, "Bits reservados para uso futuro (siempre 0 aquí)."),
        campo_entero("Banderas", _nombres_banderas(banderas), banderas, 8, "Controlan la conexión: SYN abre, ACK confirma, PSH entrega ya, FIN cierra."),
        campo_entero("Ventana", ventana, ventana, 16, "Bytes que el emisor puede recibir sin confirmar (control de flujo)."),
        campo_entero("Checksum", _texto_checksum(checksum, estado_checksum), checksum, 16, "Detecta errores en encabezado, datos y pseudo-cabecera IP."),
        campo_entero("Puntero urgente", urgente, urgente, 16, "Solo se usa con la bandera URG (no se usa aquí)."),
    ]  # fmt: skip
    if longitud_cabecera > 20:
        opciones = segmento[20:longitud_cabecera]
        campos.append(campo_bytes("Opciones", f"{len(opciones)} bytes", opciones, "Opciones TCP (no se interpretan en este simulador)."))
    datos = segmento[longitud_cabecera:]
    campos.append(campo_bytes("Datos de aplicación", f"{len(datos)} bytes", datos, "Mensaje que entrega la capa de aplicación."))
    return crear_capa(
        id=ID, nombre=NOMBRE, osi=OSI, pdu="Segmento", dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos, datos=segmento, bytes_encabezado=longitud_cabecera,
    )  # fmt: skip


def _describir_udp(segmento: bytes, receptor: bool, estado_checksum: str | None = None) -> Capa:
    puerto_o, puerto_d, longitud, checksum = struct.unpack("!4H", segmento[:8])
    datos = segmento[8:]
    campos = [
        campo_entero("Puerto origen", puerto_o, puerto_o, 16, "Puerto del programa que envía."),
        campo_entero("Puerto destino", puerto_d, puerto_d, 16, "Puerto del servicio de destino (53 = DNS)."),
        campo_entero("Longitud", longitud, longitud, 16, "Bytes del datagrama UDP: encabezado (8) + datos."),
        campo_entero("Checksum", _texto_checksum(checksum, estado_checksum), checksum, 16, "Detecta errores; 0 significaría que el emisor no lo calculó."),
        campo_bytes("Datos de aplicación", f"{len(datos)} bytes", datos, "Mensaje que entrega la capa de aplicación."),
    ]  # fmt: skip
    return crear_capa(
        id=ID, nombre=NOMBRE, osi=OSI, pdu="Datagrama", dispositivo=DISPOSITIVO,
        explicacion=EXPLICACION_RX if receptor else EXPLICACION_TX,
        campos=campos, datos=segmento, bytes_encabezado=8,
    )  # fmt: skip


# ===========================================================================
# Encapsular
# ===========================================================================
def _validar_u32(valor: int, nombre: str) -> None:
    if not 0 <= valor <= 0xFFFFFFFF:
        raise ErrorValidacion(f"El {nombre} debe estar entre 0 y 4294967295.")


def encapsular(
    protocolo: str,
    datos: bytes,
    ip_origen: str,
    ip_destino: str,
    puerto_origen: int,
    puerto_destino: int,
    *,
    seq: int = SEQ_POR_DEFECTO,
    ack: int = ACK_POR_DEFECTO,
    banderas: tuple[str, ...] = ("PSH", "ACK"),
    ventana: int = VENTANA_POR_DEFECTO,
) -> Capa:
    """Agrega el encabezado TCP o UDP (con su checksum) a los datos de aplicación."""
    if protocolo == "TCP":
        _validar_u32(seq, "número de secuencia")
        _validar_u32(ack, "número de ACK")
        mascara = sum(valor for nombre, valor in BANDERAS_TCP if nombre in banderas)
        # El checksum se calcula con el campo en 0 y luego se escribe en su lugar.
        sin_checksum = struct.pack("!HHIIBBHHH", puerto_origen, puerto_destino, seq, ack, 5 << 4, mascara, ventana, 0, 0) + datos
        pseudo = _pseudo_cabecera(ip_origen, ip_destino, PROTOCOLO_IP["TCP"], len(sin_checksum))
        checksum = checksum_internet(pseudo + sin_checksum)
        segmento = sin_checksum[:16] + struct.pack("!H", checksum) + sin_checksum[18:]
        return _describir_tcp(segmento, receptor=False)
    if protocolo == "UDP":
        longitud = 8 + len(datos)
        if longitud > 0xFFFF:
            raise ErrorValidacion("El datagrama UDP no puede superar 65535 bytes.")
        sin_checksum = struct.pack("!4H", puerto_origen, puerto_destino, longitud, 0) + datos
        pseudo = _pseudo_cabecera(ip_origen, ip_destino, PROTOCOLO_IP["UDP"], longitud)
        checksum = checksum_internet(pseudo + sin_checksum) or 0xFFFF  # en UDP, 0 significa "sin checksum"
        segmento = sin_checksum[:6] + struct.pack("!H", checksum) + sin_checksum[8:]
        return _describir_udp(segmento, receptor=False)
    raise ErrorValidacion(f"Protocolo de transporte no soportado: {protocolo}.")


# ===========================================================================
# Desencapsular
# ===========================================================================
def desencapsular(numero_protocolo: int, segmento: bytes, ip_origen: str, ip_destino: str) -> Desencapsulado:
    """Valida un segmento TCP/UDP recibido. Entrega los datos en `carga` y los puertos en `info`."""
    nombre = NOMBRE_POR_PROTOCOLO_IP.get(numero_protocolo)
    pasos: list[Paso] = []

    def fallar(codigo: str, accion: str, detalle: str, mensaje: str, capa: Capa | None = None) -> Desencapsulado:
        pasos.append(Paso(ID, accion, "ERROR", detalle))
        return Desencapsulado(capa, b"", pasos, ErrorCapa(ID, codigo, mensaje))

    if nombre is None:
        return fallar("PROTOCOLO_NO_SOPORTADO", "Identificar protocolo de transporte", f"El número de protocolo {numero_protocolo} no es TCP (6) ni UDP (17).", "Solo se soportan TCP y UDP.")

    minimo = 20 if nombre == "TCP" else 8
    if len(segmento) < minimo:
        return fallar("SEGMENTO_CORTO", f"Leer encabezado {nombre}", f"Llegaron {len(segmento)} bytes; el encabezado {nombre} mide al menos {minimo}.", f"El segmento {nombre} es más corto que su encabezado.")

    if nombre == "TCP":
        longitud_cabecera = (segmento[12] >> 4) * 4
        if longitud_cabecera < 20 or longitud_cabecera > len(segmento):
            return fallar("DATA_OFFSET_INVALIDO", "Leer encabezado TCP", f"Data offset indica {longitud_cabecera} bytes de encabezado y llegaron {len(segmento)}.", "El campo Data offset de TCP es inválido.")
        puerto_o, puerto_d = struct.unpack("!HH", segmento[:4])
        checksum = struct.unpack("!H", segmento[16:18])[0]
    else:
        longitud_cabecera = 8
        puerto_o, puerto_d, longitud_udp, checksum = struct.unpack("!4H", segmento[:8])
        if longitud_udp != len(segmento):
            return fallar("LONGITUD_UDP_INVALIDA", "Verificar longitud UDP", f"El campo Longitud dice {longitud_udp} y el datagrama mide {len(segmento)} bytes.", "La longitud UDP no coincide con el tamaño del datagrama.", _describir_udp(segmento, True))
    pasos.append(Paso(ID, f"Leer encabezado {nombre}", "OK", f"Puertos {puerto_o} → {puerto_d}, encabezado de {longitud_cabecera} bytes."))

    # Verificación del checksum con la pseudo-cabecera.
    describir = _describir_tcp if nombre == "TCP" else _describir_udp
    if nombre == "UDP" and checksum == 0:
        pasos.append(Paso(ID, "Verificar checksum UDP", "OK", "El emisor no calculó checksum (permitido en UDP sobre IPv4)."))
        capa = describir(segmento, True, "no calculado")
    else:
        pseudo = _pseudo_cabecera(ip_origen, ip_destino, numero_protocolo, len(segmento))
        if verificar_checksum(pseudo + segmento):
            pasos.append(Paso(ID, f"Verificar checksum {nombre}", "OK", f"Checksum 0x{checksum:04X} correcto (pseudo-cabecera + segmento suman 0xFFFF)."))
            capa = describir(segmento, True, "correcto")
        else:
            # Lo que debió valer el checksum: se recalcula con ese campo en cero.
            sin_checksum = bytearray(segmento)
            posicion = 16 if nombre == "TCP" else 6
            sin_checksum[posicion : posicion + 2] = b"\x00\x00"
            esperado = checksum_internet(pseudo + bytes(sin_checksum)) or (0xFFFF if nombre == "UDP" else 0)
            return fallar(
                f"CHECKSUM_{nombre}_INVALIDO",
                f"Verificar checksum {nombre}",
                f"Checksum recibido 0x{checksum:04X} ≠ calculado 0x{esperado:04X}.",
                f"El checksum {nombre} no coincide: el segmento llegó dañado y se descarta.",
                describir(segmento, True, "incorrecto"),
            )

    info = {"transporte": nombre, "puerto_origen": puerto_o, "puerto_destino": puerto_d}
    return Desencapsulado(capa, segmento[longitud_cabecera:], pasos, None, info)
