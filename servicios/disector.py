"""Disector estilo Wireshark: lee los BYTES de una trama y arma la fila y el árbol de protocolos.

A diferencia del receptor del simulador (que se detiene en el primer error y descarta la trama),
el disector SIGUE ADELANTE y muestra todo lo que pueda leer, marcando lo que está mal. Por eso:
  - no lanza excepciones con tramas dañadas, truncadas o basura: lo que no entiende queda como
    un nodo "Data (N bytes)";
  - los checksums y el FCS se muestran como [correcto] o [incorrecto, debería ser 0x...].

Cada nodo del árbol es un diccionario:
  titulo        texto como lo mostraría Wireshark ("Time to Live: 64")
  filtro        nombre del campo en Wireshark ("ip.ttl"), para la barra de estado
  inicio_byte   dónde empieza dentro de la captura
  largo_bytes   cuántos bytes ocupa (0 si es un dato calculado que no está en la trama)
  explicacion   frase corta en español
  hijos         lista de nodos
  bits          (solo campos de menos de un byte) patrón como "0100 ....", para la barra de estado
"""
from __future__ import annotations

import struct

from capas import enlace, red, transporte
from capas.utilidades import bytes_a_ip, checksum_internet, verificar_checksum

LONGITUD_ETHERNET = enlace.LONGITUD_CABECERA  # 14
LONGITUD_FCS = enlace.LONGITUD_FCS  # 4
PUERTO_HTTP, PUERTO_DNS = 80, 53
# Una trama con FCS mide al menos 14 + 4 bytes; con menos no hay forma de reconocer un FCS.
MINIMO_CON_FCS = LONGITUD_ETHERNET + LONGITUD_FCS

EXPLICACIONES = {
    "frame": "Datos de la captura: lo que Wireshark sabe de la trama como un todo (no viajan por el cable).",
    "eth.dst": "MAC de la tarjeta que debe recibir la trama; los switches la leen para reenviarla.",
    "eth.src": "MAC de la tarjeta que envió la trama.",
    "eth.type": "Qué protocolo viaja en la carga: 0x0800 = IPv4.",
    "eth.padding": "Ceros que Ethernet agrega para llegar a la carga mínima de 46 bytes (IP los ignora con su longitud total).",
    "eth.fcs": "CRC-32 de toda la trama. La tarjeta de red lo verifica y lo quita, por eso casi nunca aparece en una captura.",
    "ip.version": "Versión del protocolo IP (4 = IPv4).",
    "ip.hdr_len": "Largo del encabezado IP en palabras de 4 bytes (5 = 20 bytes).",
    "ip.dsfield": "Prioridad del tráfico (DSCP) y aviso de congestión (ECN); 0 aquí.",
    "ip.len": "Encabezado + datos. Permite descartar el relleno de Ethernet.",
    "ip.id": "Identifica el paquete original (sirve para reensamblar fragmentos).",
    "ip.flags": "Bits de control de la fragmentación.",
    "ip.flags.df": "DF = no fragmentar.",
    "ip.flags.mf": "MF = hay más fragmentos detrás de este.",
    "ip.frag_offset": "Posición del fragmento dentro del paquete original (en bytes).",
    "ip.ttl": "Tiempo de vida: cada router resta 1; al llegar a 0 se descarta.",
    "ip.proto": "Protocolo de la carga: 6 = TCP, 17 = UDP.",
    "ip.checksum": "Detecta errores en el encabezado IP (no en los datos).",
    "ip.src": "Dirección del equipo que envía.",
    "ip.dst": "Dirección del equipo al que va dirigido.",
    "tcp.srcport": "Puerto del programa que envía (efímero en el cliente).",
    "tcp.dstport": "Puerto del servicio de destino (80 = HTTP).",
    "tcp.len": "Bytes de datos del segmento (sin el encabezado TCP). Lo calcula Wireshark.",
    "tcp.seq": "Posición del primer byte de datos en el flujo. Wireshark suele mostrarla relativa; aquí es el valor crudo.",
    "tcp.nxtseq": "Número de secuencia que debería llevar el siguiente segmento. Lo calcula Wireshark.",
    "tcp.ack": "Siguiente byte que el emisor espera recibir del otro extremo.",
    "tcp.hdr_len": "Largo del encabezado TCP en palabras de 4 bytes.",
    "tcp.flags": "Bits de control: SYN abre, ACK confirma, PSH entrega ya, FIN cierra.",
    "tcp.window_size_value": "Bytes que el emisor puede recibir sin confirmar (control de flujo).",
    "tcp.checksum": "Detecta errores en encabezado, datos y pseudo-cabecera IP.",
    "tcp.urgent_pointer": "Solo se usa con la bandera URG.",
    "tcp.options": "Opciones TCP (el simulador no las genera).",
    "tcp.payload": "Los datos que entrega TCP a la capa de aplicación.",
    "udp.srcport": "Puerto del programa que envía.",
    "udp.dstport": "Puerto del servicio de destino (53 = DNS).",
    "udp.length": "Bytes del datagrama UDP: encabezado (8) + datos.",
    "udp.checksum": "Detecta errores; 0 significa que el emisor no lo calculó.",
    "udp.payload": "Los datos que entrega UDP a la capa de aplicación.",
    "http": "Mensaje de la capa de aplicación: texto con una línea de petición, cabeceras y cuerpo.",
    "http.request.line": "Línea de petición: método, recurso y versión de HTTP.",
    "http.content_length": "Tamaño del cuerpo en bytes (no en caracteres).",
    "http.file_data": "El cuerpo del mensaje, codificado en UTF-8.",
    "dns": "Consulta DNS: pregunta qué dirección IP tiene un nombre.",
    "dns.id": "Número que permite emparejar la respuesta con esta consulta.",
    "dns.flags": "QR indica consulta o respuesta; RD pide resolución recursiva.",
    "dns.count.queries": "Cantidad de preguntas.",
    "dns.count.answers": "Cantidad de respuestas (0 en una consulta).",
    "dns.count.auth_rr": "Cantidad de registros de autoridad.",
    "dns.count.add_rr": "Cantidad de registros adicionales.",
    "dns.qry.name": "Nombre consultado: cada etiqueta lleva su longitud y termina en un byte 0.",
    "dns.qry.type": "Tipo de registro pedido: A = dirección IPv4.",
    "dns.qry.class": "Clase de red: IN = Internet.",
    "data": "Bytes que el disector no sabe interpretar.",
}

NOMBRES_TIPO_DNS = {1: ("A", "Host Address"), 2: ("NS", "Authoritative Name Server"), 5: ("CNAME", "Canonical NAME for an alias"), 15: ("MX", "Mail Exchange"), 16: ("TXT", "Text strings"), 28: ("AAAA", "IPv6 Address")}
NOMBRES_ECN = {0: "Not-ECT", 1: "ECT(1)", 2: "ECT(0)", 3: "CE"}


# ===========================================================================
# Piezas para armar nodos
# ===========================================================================
def _nodo(titulo: str, inicio: int, largo: int, filtro: str = "", hijos: list | None = None, bits: str | None = None) -> dict:
    nodo = {
        "titulo": titulo, "filtro": filtro, "inicio_byte": inicio, "largo_bytes": largo,
        "explicacion": EXPLICACIONES.get(filtro, ""), "hijos": hijos or [],
    }  # fmt: skip
    if bits is not None:
        nodo["bits"] = bits
    return nodo


def _patron_bits(valor: int, mascara: int, ancho: int) -> str:
    """Patrón de Wireshark: solo se ven los bits de la máscara y el resto son puntos ("0100 ....")."""
    texto = ""
    for i in range(ancho - 1, -1, -1):
        texto += str((valor >> i) & 1) if mascara & (1 << i) else "."
        if i % 4 == 0 and i:
            texto += " "
    return texto


def _campo_bits(valor: int, mascara: int, ancho: int, inicio: int, largo: int, etiqueta: str, texto: str, filtro: str) -> dict:
    """Nodo de un campo de menos de un byte (o que no empieza en límite de byte)."""
    patron = _patron_bits(valor, mascara, ancho)
    return _nodo(f"{patron} = {etiqueta}: {texto}", inicio, largo, filtro, bits=patron)


def _valor_de_mascara(valor: int, mascara: int) -> int:
    return (valor & mascara) >> ((mascara & -mascara).bit_length() - 1)


def _estado(correcto: bool | None, esperado: str = "") -> str:
    """Etiqueta que acompaña a un checksum o al FCS."""
    if correcto is None:
        return "[no verificado]"
    return "[correcto]" if correcto else f"[incorrecto, debería ser {esperado}]"


def _nodo_datos(inicio: int, fin: int) -> dict:
    return _nodo(f"Data ({fin - inicio} bytes)", inicio, fin - inicio, "data")


def _mac(datos: bytes) -> str:
    return ":".join(f"{b:02x}" for b in datos)  # Wireshark las muestra en minúsculas


# ===========================================================================
# Ethernet, IPv4, TCP, UDP
# ===========================================================================
def _ethernet(captura: bytes, tiene_fcs: bool, fila: dict) -> list[dict]:
    """Devuelve los nodos de Ethernet II y de todo lo que lleva dentro."""
    n = len(captura)
    if n < LONGITUD_ETHERNET:
        fila["problemas"].append(f"Trama truncada: solo {n} bytes y el encabezado Ethernet mide 14.")
        fila["info"] = f"Trama truncada ({n} bytes)"
        return [_nodo_datos(0, n)] if n else []

    destino, origen = captura[0:6], captura[6:12]
    (tipo,) = struct.unpack("!H", captura[12:14])
    nombre_tipo = enlace.ETHERTYPES.get(tipo, "Unknown")
    fila["origen"], fila["destino"] = _mac(origen), _mac(destino)
    fila["info"] = f"Tipo Ethernet 0x{tipo:04x} ({nombre_tipo})"
    hijos = [
        _nodo(f"Destination: {_mac(destino)}", 0, 6, "eth.dst"),
        _nodo(f"Source: {_mac(origen)}", 6, 6, "eth.src"),
        _nodo(f"Type: {nombre_tipo} (0x{tipo:04x})", 12, 2, "eth.type"),
    ]

    fin_cuerpo = n - LONGITUD_FCS if tiene_fcs else n
    fin_paquete = fin_cuerpo
    if tipo == enlace.ETHERTYPE_IPV4:
        superiores, fin_paquete = _ipv4(captura, LONGITUD_ETHERNET, fin_cuerpo, fila)
    elif fin_cuerpo > LONGITUD_ETHERNET:
        fila["problemas"].append(f"EtherType 0x{tipo:04x} ({nombre_tipo}): el simulador solo interpreta IPv4.")
        superiores = [_nodo_datos(LONGITUD_ETHERNET, fin_cuerpo)]
    else:
        superiores = []

    if fin_cuerpo > fin_paquete:  # relleno que Ethernet agregó para llegar a 46 bytes de carga
        relleno = captura[fin_paquete:fin_cuerpo]
        hijos.append(_nodo(f"Padding: {relleno.hex()}", fin_paquete, len(relleno), "eth.padding"))
    if tiene_fcs:
        hijos.append(_nodo_fcs(captura, fila))

    titulo = f"Ethernet II, Src: {_mac(origen)}, Dst: {_mac(destino)}"
    return [_nodo(titulo, 0, LONGITUD_ETHERNET, "eth", hijos)] + superiores


def _nodo_fcs(captura: bytes, fila: dict) -> dict:
    """El FCS se compara byte a byte, igual que en el receptor. Se muestra como Wireshark: en el
    orden en que aparece en el volcado (primer byte = dígitos de la izquierda)."""
    recibido = captura[-LONGITUD_FCS:]
    esperado = enlace.fcs_en_cable(captura[:-LONGITUD_FCS])
    if recibido != esperado:
        fila["problemas"].append("El FCS (CRC-32) de la trama no coincide: se dañó en el medio.")
    texto = _estado(recibido == esperado, f"0x{esperado.hex()}")
    return _nodo(f"Frame check sequence: 0x{recibido.hex()} {texto}", len(captura) - LONGITUD_FCS, LONGITUD_FCS, "eth.fcs")


def _ipv4(captura: bytes, inicio: int, limite: int, fila: dict) -> tuple[list[dict], int]:
    """Nodos de IPv4 y de su carga. Devuelve (nodos, fin del paquete); lo que sobra es relleno."""
    datos = captura[inicio:limite]
    fila["protocolos"].append("ip")
    if len(datos) < red.LONGITUD_CABECERA:
        fila["protocolo"], fila["info"] = "IPv4", "Paquete IPv4 truncado"
        fila["problemas"].append(f"Paquete IPv4 truncado: {len(datos)} bytes y el encabezado mide 20.")
        return ([_nodo_datos(inicio, limite)] if datos else []), limite

    (version_ihl, dscp_ecn, total, ident, banderas_desp, ttl, protocolo, checksum, origen, destino) = struct.unpack(
        "!BBHHHBBH4s4s", datos[:20]
    )
    version, ihl = version_ihl >> 4, version_ihl & 0x0F
    longitud_cabecera = ihl * 4
    if version != 4:
        fila["problemas"].append(f"La versión IP es {version}; el simulador solo interpreta IPv4.")
    if ihl < 5 or longitud_cabecera > len(datos):
        fila["problemas"].append(f"IHL = {ihl} no es válido; se muestran los 20 bytes básicos del encabezado.")
        longitud_cabecera = 20

    # Hasta dónde llega el paquete: la longitud total manda; lo que sobra es relleno de Ethernet.
    fin = len(datos)
    if total < longitud_cabecera:
        fila["problemas"].append(f"Longitud total de IP inválida ({total} bytes).")
    elif total > len(datos):
        fila["problemas"].append(f"Paquete truncado: la longitud total dice {total} bytes y la captura trae {len(datos)}.")
    else:
        fin = total
    completo = fin == total and total >= longitud_cabecera

    cabecera = datos[:longitud_cabecera]
    sin_checksum = cabecera[:10] + b"\x00\x00" + cabecera[12:]
    esperado = checksum_internet(sin_checksum)
    correcto = verificar_checksum(cabecera)
    if not correcto:
        fila["problemas"].append("El checksum de la cabecera IPv4 no coincide.")

    ip_origen, ip_destino = bytes_a_ip(origen), bytes_a_ip(destino)
    fila["origen"], fila["destino"] = ip_origen, ip_destino
    nombre_protocolo = transporte.NOMBRE_POR_PROTOCOLO_IP.get(protocolo, "Unknown")
    fila["protocolo"], fila["info"] = "IPv4", f"Protocolo IP {protocolo} ({nombre_protocolo})"

    dscp, ecn = dscp_ecn >> 2, dscp_ecn & 0x03
    nombre_dscp = "CS0" if dscp == 0 else str(dscp)
    banderas, desplazamiento = banderas_desp >> 13, banderas_desp & 0x1FFF
    es_fragmento = bool(banderas & 0b001) or desplazamiento != 0
    byte_banderas = banderas_desp >> 8
    hijos = [
        _campo_bits(version_ihl, 0xF0, 8, inicio, 1, "Version", str(version), "ip.version"),
        _campo_bits(version_ihl, 0x0F, 8, inicio, 1, "Header Length", f"{ihl * 4} bytes ({ihl})", "ip.hdr_len"),
        _nodo(f"Differentiated Services Field: 0x{dscp_ecn:02x} (DSCP: {nombre_dscp}, ECN: {NOMBRES_ECN[ecn]})", inicio + 1, 1, "ip.dsfield"),
        _nodo(f"Total Length: {total}", inicio + 2, 2, "ip.len"),
        _nodo(f"Identification: 0x{ident:04x} ({ident})", inicio + 4, 2, "ip.id"),
        _nodo(
            f"{_patron_bits(byte_banderas, 0xE0, 8)} = Flags: 0x{banderas:x}", inicio + 6, 1, "ip.flags",
            [
                _campo_bits(byte_banderas, 0x80, 8, inicio + 6, 1, "Reserved bit", "Set" if banderas & 0b100 else "Not set", "ip.flags.rb"),
                _campo_bits(byte_banderas, 0x40, 8, inicio + 6, 1, "Don't fragment", "Set" if banderas & 0b010 else "Not set", "ip.flags.df"),
                _campo_bits(byte_banderas, 0x20, 8, inicio + 6, 1, "More fragments", "Set" if banderas & 0b001 else "Not set", "ip.flags.mf"),
            ],
            bits=_patron_bits(byte_banderas, 0xE0, 8),
        ),
        _campo_bits(banderas_desp, 0x1FFF, 16, inicio + 6, 2, "Fragment Offset", str(desplazamiento * 8), "ip.frag_offset"),
        _nodo(f"Time to Live: {ttl}", inicio + 8, 1, "ip.ttl"),
        _nodo(f"Protocol: {nombre_protocolo} ({protocolo})", inicio + 9, 1, "ip.proto"),
        _nodo(f"Header Checksum: 0x{checksum:04x} {_estado(correcto, f'0x{esperado:04x}')}", inicio + 10, 2, "ip.checksum"),
        _nodo(f"Source Address: {ip_origen}", inicio + 12, 4, "ip.src"),
        _nodo(f"Destination Address: {ip_destino}", inicio + 16, 4, "ip.dst"),
    ]  # fmt: skip
    if longitud_cabecera > 20:
        opciones = longitud_cabecera - 20
        hijos.append(_nodo(f"Options: ({opciones} bytes)", inicio + 20, opciones, "ip.options"))
        fila["problemas"].append("El paquete trae opciones IP; el simulador no las interpreta.")

    nodo_ip = _nodo(f"Internet Protocol Version 4, Src: {ip_origen}, Dst: {ip_destino}", inicio, longitud_cabecera, "ip", hijos)
    inicio_carga, fin_carga = inicio + longitud_cabecera, inicio + fin
    if inicio_carga >= fin_carga:
        return [nodo_ip], fin_carga

    contexto = {"origen": origen, "destino": destino, "completo": completo}
    if es_fragmento:
        fila["info"] = f"Fragmented IP protocol (proto={nombre_protocolo} {protocolo}, off={desplazamiento * 8}, ID={ident:04x})"
        return [nodo_ip, _nodo_datos(inicio_carga, fin_carga)], fin_carga
    if protocolo == 6 and version == 4:
        return [nodo_ip] + _tcp(captura, inicio_carga, fin_carga, contexto, fila), fin_carga
    if protocolo == 17 and version == 4:
        return [nodo_ip] + _udp(captura, inicio_carga, fin_carga, contexto, fila), fin_carga
    return [nodo_ip, _nodo_datos(inicio_carga, fin_carga)], fin_carga


def _checksum_de_transporte(segmento: bytes, posicion_checksum: int, protocolo: int, contexto: dict) -> tuple[bool | None, int]:
    """Verifica un checksum TCP/UDP (con pseudo-cabecera). None si no se puede verificar."""
    if not contexto["completo"]:
        return None, 0
    pseudo = contexto["origen"] + contexto["destino"] + struct.pack("!BBH", 0, protocolo, len(segmento))
    sin_checksum = segmento[:posicion_checksum] + b"\x00\x00" + segmento[posicion_checksum + 2 :]
    esperado = checksum_internet(pseudo + sin_checksum)
    return verificar_checksum(pseudo + segmento), esperado


def _tcp(captura: bytes, inicio: int, fin: int, contexto: dict, fila: dict) -> list[dict]:
    segmento = captura[inicio:fin]
    fila["protocolos"].append("tcp")
    fila["protocolo"] = "TCP"
    if len(segmento) < 20:
        fila["info"] = "Segmento TCP truncado"
        fila["problemas"].append(f"Segmento TCP truncado: {len(segmento)} bytes y el encabezado mide al menos 20.")
        return [_nodo_datos(inicio, fin)]

    puerto_o, puerto_d, seq, ack, desplazamiento, byte_banderas, ventana, checksum, urgente = struct.unpack("!HHIIBBHHH", segmento[:20])
    longitud_cabecera = (desplazamiento >> 4) * 4
    if longitud_cabecera < 20 or longitud_cabecera > len(segmento):
        fila["problemas"].append(f"Data offset inválido (encabezado de {longitud_cabecera} bytes); se muestran los 20 bytes básicos.")
        longitud_cabecera = 20
    datos = segmento[longitud_cabecera:]

    correcto, esperado = _checksum_de_transporte(segmento, 16, 6, contexto)
    if correcto is False:
        fila["problemas"].append("El checksum de TCP no coincide.")
    valor_banderas = ((desplazamiento & 0x0F) << 8) | byte_banderas  # 12 bits, como en Wireshark
    # Wireshark lista las banderas de la menos a la más significativa: FIN, SYN, RST, PSH, ACK...
    activas = [nombre for nombre, mascara in reversed(transporte.BANDERAS_TCP) if byte_banderas & mascara]
    texto_banderas = ", ".join(activas)
    siguiente = (seq + len(datos) + (1 if byte_banderas & 0x03 else 0)) & 0xFFFFFFFF  # SYN y FIN cuentan 1
    resumen = "".join(letra if byte_banderas & mascara else "·" for letra, mascara in (
        ("C", 0x80), ("E", 0x40), ("U", 0x20), ("A", 0x10), ("P", 0x08), ("R", 0x04), ("S", 0x02), ("F", 0x01)
    ))  # fmt: skip

    def bandera(mascara: int, etiqueta: str, filtro: str) -> dict:
        byte = inicio + (12 if mascara > 0xFF else 13)
        return _campo_bits(valor_banderas, mascara, 12, byte, 1, etiqueta, "Set" if valor_banderas & mascara else "Not set", filtro)

    hijos_banderas = [
        bandera(0xE00, "Reserved", "tcp.flags.res"),
        bandera(0x100, "Accurate ECN", "tcp.flags.ae"),
        bandera(0x080, "Congestion Window Reduced", "tcp.flags.cwr"),
        bandera(0x040, "ECN-Echo", "tcp.flags.ece"),
        bandera(0x020, "Urgent", "tcp.flags.urg"),
        bandera(0x010, "Acknowledgment", "tcp.flags.ack"),
        bandera(0x008, "Push", "tcp.flags.push"),
        bandera(0x004, "Reset", "tcp.flags.reset"),
        bandera(0x002, "Syn", "tcp.flags.syn"),
        bandera(0x001, "Fin", "tcp.flags.fin"),
        _nodo(f"[TCP Flags: ···{'N' if valor_banderas & 0x100 else '·'}{resumen}]", inicio + 12, 2, "tcp.flags.str"),
    ]  # fmt: skip
    hijos = [
        _nodo(f"Source Port: {puerto_o}", inicio, 2, "tcp.srcport"),
        _nodo(f"Destination Port: {puerto_d}", inicio + 2, 2, "tcp.dstport"),
        _nodo(f"[TCP Segment Len: {len(datos)}]", inicio, 0, "tcp.len"),
        _nodo(f"Sequence Number: {seq}", inicio + 4, 4, "tcp.seq"),
        _nodo(f"[Next Sequence Number: {siguiente}]", inicio + 4, 0, "tcp.nxtseq"),
        _nodo(f"Acknowledgment Number: {ack}", inicio + 8, 4, "tcp.ack"),
        _campo_bits(desplazamiento, 0xF0, 8, inicio + 12, 1, "Header Length", f"{longitud_cabecera} bytes ({longitud_cabecera // 4})", "tcp.hdr_len"),
        _nodo(f"Flags: 0x{valor_banderas:03x} ({texto_banderas})", inicio + 12, 2, "tcp.flags", hijos_banderas),
        _nodo(f"Window: {ventana}", inicio + 14, 2, "tcp.window_size_value"),
        _nodo(f"Checksum: 0x{checksum:04x} {_estado(correcto, f'0x{esperado:04x}')}", inicio + 16, 2, "tcp.checksum"),
        _nodo(f"Urgent Pointer: {urgente}", inicio + 18, 2, "tcp.urgent_pointer"),
    ]  # fmt: skip
    if longitud_cabecera > 20:
        hijos.append(_nodo(f"Options: ({longitud_cabecera - 20} bytes)", inicio + 20, longitud_cabecera - 20, "tcp.options"))
        fila["problemas"].append("El segmento trae opciones TCP; el simulador no las interpreta.")
    if datos:
        hijos.append(_nodo(f"TCP payload ({len(datos)} bytes)", inicio + longitud_cabecera, len(datos), "tcp.payload"))

    fila["info"] = f"{puerto_o} → {puerto_d} [{texto_banderas or '<None>'}] Seq={seq} Ack={ack} Win={ventana} Len={len(datos)}"
    titulo = f"Transmission Control Protocol, Src Port: {puerto_o}, Dst Port: {puerto_d}, Seq: {seq}, Ack: {ack}, Len: {len(datos)}"
    nodos = [_nodo(titulo, inicio, longitud_cabecera, "tcp", hijos)]
    if datos:
        inicio_datos = inicio + longitud_cabecera
        aplicacion = _http(captura, inicio_datos, fin, fila) if PUERTO_HTTP in (puerto_o, puerto_d) else None
        nodos += aplicacion if aplicacion else [_nodo_datos(inicio_datos, fin)]
    return nodos


def _udp(captura: bytes, inicio: int, fin: int, contexto: dict, fila: dict) -> list[dict]:
    datagrama = captura[inicio:fin]
    fila["protocolos"].append("udp")
    fila["protocolo"] = "UDP"
    if len(datagrama) < 8:
        fila["info"] = "Datagrama UDP truncado"
        fila["problemas"].append(f"Datagrama UDP truncado: {len(datagrama)} bytes y el encabezado mide 8.")
        return [_nodo_datos(inicio, fin)]

    puerto_o, puerto_d, longitud, checksum = struct.unpack("!4H", datagrama[:8])
    datos = datagrama[8:]
    if longitud != len(datagrama):
        fila["problemas"].append(f"La longitud UDP dice {longitud} bytes y el datagrama mide {len(datagrama)}.")
    if checksum == 0:
        texto_checksum = "[no calculado]"  # en UDP sobre IPv4, 0 significa "sin checksum"
    else:
        correcto, esperado = _checksum_de_transporte(datagrama, 6, 17, contexto)
        if correcto is False:
            fila["problemas"].append("El checksum de UDP no coincide.")
        texto_checksum = _estado(correcto, f"0x{esperado:04x}")
    hijos = [
        _nodo(f"Source Port: {puerto_o}", inicio, 2, "udp.srcport"),
        _nodo(f"Destination Port: {puerto_d}", inicio + 2, 2, "udp.dstport"),
        _nodo(f"Length: {longitud}", inicio + 4, 2, "udp.length"),
        _nodo(f"Checksum: 0x{checksum:04x} {texto_checksum}", inicio + 6, 2, "udp.checksum"),
    ]  # fmt: skip
    if datos:
        hijos.append(_nodo(f"UDP payload ({len(datos)} bytes)", inicio + 8, len(datos), "udp.payload"))

    fila["info"] = f"{puerto_o} → {puerto_d} Len={len(datos)}"
    nodos = [_nodo(f"User Datagram Protocol, Src Port: {puerto_o}, Dst Port: {puerto_d}", inicio, 8, "udp", hijos)]
    if datos:
        aplicacion = _dns(captura, inicio + 8, fin, fila) if PUERTO_DNS in (puerto_o, puerto_d) else None
        nodos += aplicacion if aplicacion else [_nodo_datos(inicio + 8, fin)]
    return nodos


# ===========================================================================
# Aplicación: HTTP y DNS
# ===========================================================================
def _texto(datos: bytes) -> str:
    """Texto de una línea tal como la muestra Wireshark: los saltos de línea se ven como \\r\\n."""
    return datos.decode("utf-8", "backslashreplace").replace("\r", "\\r").replace("\n", "\\n")


def _http(captura: bytes, inicio: int, fin: int, fila: dict) -> list[dict] | None:
    """Nodos de una petición HTTP, o None si los bytes no parecen una (queda como TCP + Data)."""
    datos = captura[inicio:fin]
    fin_cabecera = datos.find(b"\r\n\r\n")
    if fin_cabecera < 0:
        return None
    lineas = datos[:fin_cabecera].split(b"\r\n")
    partes = lineas[0].split(b" ")
    if len(partes) != 3 or not partes[2].startswith(b"HTTP/"):
        return None
    metodo, recurso, version = (parte.decode("ascii", "backslashreplace") for parte in partes)

    hijos, cursor, host, tipo = [], inicio, "", ""
    longitud_cuerpo = None
    for indice, linea in enumerate(lineas):
        largo = len(linea) + 2  # incluye el CRLF
        if indice == 0:
            subnodos = [
                _nodo(f"Request Method: {metodo}", cursor, len(partes[0]), "http.request.method"),
                _nodo(f"Request URI: {recurso}", cursor + len(partes[0]) + 1, len(partes[1]), "http.request.uri"),
                _nodo(f"Request Version: {version}", cursor + len(partes[0]) + len(partes[1]) + 2, len(partes[2]), "http.request.version"),
            ]  # fmt: skip
            hijos.append(_nodo(_texto(linea + b"\r\n"), cursor, largo, "", subnodos))  # Wireshark no le pone filtro a la línea de petición
        else:
            nombre, _, valor = linea.partition(b":")
            clave, valor = nombre.strip().lower(), valor.strip().decode("ascii", "backslashreplace")
            subnodos = []
            if clave == b"host":
                host = valor
            elif clave == b"content-type":
                tipo = valor
            elif clave == b"content-length" and valor.isdigit():
                longitud_cuerpo = int(valor)
                subnodos = [_nodo(f"[Content length: {valor}]", cursor, 0, "http.content_length")]
            hijos.append(_nodo(_texto(linea + b"\r\n"), cursor, largo, "http.request.line", subnodos))
        cursor += largo
    hijos.append(_nodo("\\r\\n", cursor, 2, ""))
    cursor += 2
    if host:
        hijos.append(_nodo(f"[Full request URI: http://{host}{recurso}]", cursor, 0, "http.request.full_uri"))

    cuerpo = datos[fin_cabecera + 4 :]
    nodos_aparte = []
    if cuerpo:
        hijos.append(_nodo(f"File Data: {len(cuerpo)} bytes", cursor, len(cuerpo), "http.file_data"))
        if tipo.startswith("text/"):
            lineas_cuerpo, posicion = [], cursor
            for linea in cuerpo.splitlines(keepends=True):
                lineas_cuerpo.append(_nodo(_texto(linea), posicion, len(linea), "data.text"))
                posicion += len(linea)
            titulo = f"Line-based text data: {tipo.split(';')[0]} ({len(lineas_cuerpo)} lines)"
            nodos_aparte.append(_nodo(titulo, cursor, len(cuerpo), "data-text-lines", lineas_cuerpo))
    if longitud_cuerpo is not None and longitud_cuerpo != len(cuerpo):
        fila["problemas"].append(f"Content-Length dice {longitud_cuerpo} bytes y el cuerpo mide {len(cuerpo)}.")

    fila["protocolos"].append("http")
    fila["protocolo"], fila["info"] = "HTTP", f"{metodo} {recurso} {version}"
    return [_nodo("Hypertext Transfer Protocol", inicio, len(datos), "http", hijos)] + nodos_aparte


def _leer_nombre_dns(datos: bytes, posicion: int) -> tuple[str, int, int] | None:
    """Lee un nombre DNS: (nombre, posición siguiente, cantidad de etiquetas). None si es inválido."""
    etiquetas = []
    while posicion < len(datos):
        largo = datos[posicion]
        posicion += 1
        if largo == 0:
            return ".".join(etiquetas) or "<Root>", posicion, len(etiquetas)
        if largo & 0xC0 or posicion + largo > len(datos):  # etiqueta comprimida o incompleta
            return None
        etiquetas.append(datos[posicion : posicion + largo].decode("ascii", "backslashreplace"))
        posicion += largo
    return None


def _dns(captura: bytes, inicio: int, fin: int, fila: dict) -> list[dict] | None:
    """Nodos de un mensaje DNS (consulta), o None si es demasiado corto para serlo."""
    datos = captura[inicio:fin]
    if len(datos) < 12:
        return None
    ident, banderas, preguntas, respuestas, autoridad, adicionales = struct.unpack("!6H", datos[:12])
    es_respuesta = bool(banderas & 0x8000)
    tipo_mensaje = "Standard query response" if es_respuesta else "Standard query"
    operacion = (banderas >> 11) & 0x0F
    if operacion:
        tipo_mensaje = f"Opcode {operacion}"

    def bandera(mascara: int, etiqueta: str, texto: str, filtro: str) -> dict:
        return _campo_bits(banderas, mascara, 16, inicio + 2, 2, etiqueta, texto, filtro)

    hijos_banderas = [
        bandera(0x8000, "Response", "Message is a response" if es_respuesta else "Message is a query", "dns.flags.response"),
        bandera(0x7800, "Opcode", f"{'Standard query' if operacion == 0 else 'Other'} ({operacion})", "dns.flags.opcode"),
        bandera(0x0200, "Truncated", "Message is truncated" if banderas & 0x0200 else "Message is not truncated", "dns.flags.truncated"),
        bandera(0x0100, "Recursion desired", "Do query recursively" if banderas & 0x0100 else "Don't do query recursively", "dns.flags.recdesired"),
        bandera(0x0040, "Z", f"reserved ({_valor_de_mascara(banderas, 0x0040)})", "dns.flags.z"),
        bandera(0x0010, "Non-authenticated data", "Acceptable" if banderas & 0x0010 else "Unacceptable", "dns.flags.checkdisable"),
    ]  # fmt: skip
    hijos = [
        _nodo(f"Transaction ID: 0x{ident:04x}", inicio, 2, "dns.id"),
        _nodo(f"Flags: 0x{banderas:04x} {tipo_mensaje}", inicio + 2, 2, "dns.flags", hijos_banderas),
        _nodo(f"Questions: {preguntas}", inicio + 4, 2, "dns.count.queries"),
        _nodo(f"Answer RRs: {respuestas}", inicio + 6, 2, "dns.count.answers"),
        _nodo(f"Authority RRs: {autoridad}", inicio + 8, 2, "dns.count.auth_rr"),
        _nodo(f"Additional RRs: {adicionales}", inicio + 10, 2, "dns.count.add_rr"),
    ]  # fmt: skip

    posicion = 12
    resumen = f"{tipo_mensaje} 0x{ident:04x}"
    leido = _leer_nombre_dns(datos, 12) if preguntas == 1 else None
    if leido and len(datos) >= leido[1] + 4:
        nombre, posicion, etiquetas = leido
        qtipo, qclase = struct.unpack("!2H", datos[posicion : posicion + 4])
        abreviatura, descripcion = NOMBRES_TIPO_DNS.get(qtipo, (f"TYPE{qtipo}", "Unknown"))
        clase = "IN" if qclase == 1 else str(qclase)
        largo_nombre = posicion - 12
        detalle = [
            _nodo(f"Name: {nombre}", inicio + 12, largo_nombre, "dns.qry.name"),
            _nodo(f"[Name Length: {len(nombre)}]", inicio + 12, 0, "dns.qry.name.len"),
            _nodo(f"[Label Count: {etiquetas}]", inicio + 12, 0, "dns.count.labels"),
            _nodo(f"Type: {abreviatura} ({descripcion}) ({qtipo})", inicio + posicion, 2, "dns.qry.type"),
            _nodo(f"Class: {clase} (0x{qclase:04x})", inicio + posicion + 2, 2, "dns.qry.class"),
        ]  # fmt: skip
        pregunta = _nodo(f"{nombre}: type {abreviatura}, class {clase}", inicio + 12, largo_nombre + 4, "", detalle)
        hijos.append(_nodo("Queries", inicio + 12, largo_nombre + 4, "", [pregunta]))
        posicion += 4
        resumen += f" {abreviatura} {nombre}"
    elif preguntas:
        fila["problemas"].append("No se pudo leer la sección de preguntas DNS (el simulador entiende una sola pregunta bien formada).")
        resumen += " (pregunta mal formada)"
    if posicion < len(datos):  # respuestas u otros registros: el simulador no los interpreta
        hijos.append(_nodo_datos(inicio + posicion, fin))

    fila["protocolos"].append("dns")
    fila["protocolo"], fila["info"] = "DNS", resumen
    nodo = _nodo(f"Domain Name System ({'response' if es_respuesta else 'query'})", inicio, len(datos), "dns", hijos)
    return [nodo]


# ===========================================================================
# Punto de entrada
# ===========================================================================
def _nodo_frame(numero: int, n: int, fila: dict) -> dict:
    bits = n * 8
    hijos = [
        _nodo("Encapsulation type: Ethernet (1)", 0, 0, "frame.encap_type"),
        _nodo(f"Frame Number: {numero}", 0, 0, "frame.number"),
        _nodo(f"Frame Length: {n} bytes ({bits} bits)", 0, 0, "frame.len"),
        _nodo(f"Capture Length: {n} bytes ({bits} bits)", 0, 0, "frame.cap_len"),
        _nodo(f"[Protocols in frame: {':'.join(fila['protocolos'])}]", 0, 0, "frame.protocols"),
    ]  # fmt: skip
    return _nodo(f"Frame {numero}: {n} bytes on wire ({bits} bits), {n} bytes captured ({bits} bits)", 0, n, "frame", hijos)


def bytes_capturados(trama: bytes, incluye_fcs: bool) -> bytes:
    """Lo que queda en una captura: sin el FCS, salvo que se pida (la tarjeta de red ya lo verificó)."""
    quitar_fcs = not incluye_fcs and len(trama) >= MINIMO_CON_FCS
    return trama[:-LONGITUD_FCS] if quitar_fcs else trama


def disecar(trama: bytes, incluye_fcs: bool = False, *, numero: int = 1, tiempo: float = 0.0, corrompida: bool = False) -> dict:
    """Disecciona una trama del simulador (que siempre trae su FCS al final).

    `incluye_fcs=False` imita una captura normal: la tarjeta de red ya verificó y quitó el FCS,
    así que Wireshark no lo ve. `corrompida=True` avisa que se invirtió un bit en el medio.
    Devuelve la fila de la lista de paquetes, el árbol y el volcado hexadecimal. No lanza excepciones
    por el contenido de la trama.
    """
    captura = bytes_capturados(trama, incluye_fcs)
    tiene_fcs = incluye_fcs and len(trama) >= MINIMO_CON_FCS
    fila = {"protocolo": "Ethernet", "origen": "", "destino": "", "info": "", "problemas": [], "protocolos": ["eth", "ethertype"]}
    if corrompida:
        fila["problemas"].append("Se invirtió un bit de esta trama mientras viajaba por el medio.")

    nodos = _ethernet(captura, tiene_fcs, fila)
    return {
        "numero": numero,
        "tiempo": f"{tiempo:.6f}",
        "origen": fila["origen"],
        "destino": fila["destino"],
        "protocolo": fila["protocolo"],
        "longitud": len(captura),
        "info": fila["info"],
        "estado": "error" if fila["problemas"] else "ok",
        "problemas": fila["problemas"],
        "corrompida": corrompida,
        "arbol": [_nodo_frame(numero, len(captura), fila)] + nodos,
        "hex": captura.hex(),
    }
