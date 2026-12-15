# Encapsulador: simulador de encapsulación OSI y TCP/IP

Aplicación web didáctica para la materia **Interconexión de Redes de Computadores**. Escribes un mensaje (HTTP o DNS) y ves cómo:

1. **baja** por las capas del emisor (Aplicación → Transporte → Red → Enlace → Física), agregando un encabezado en cada una;
2. **viaja** como bits por el medio físico;
3. **sube** por las capas del receptor, que verifica y quita cada encabezado hasta recuperar el mensaje original.

Los cálculos son reales: los *checksums* de IPv4, TCP y UDP se calculan con el algoritmo del RFC 1071 y el FCS de Ethernet es un CRC-32. Si corrompes un solo bit en el medio, el receptor lo detecta y descarta la trama.

Además trae un **Modo Wireshark**: la misma trama que baja por el simulador se puede ver como la mostraría Wireshark (lista de paquetes, árbol de protocolos y volcado hexadecimal sincronizados) y se puede descargar como archivo `.pcap` para abrirlo en Wireshark de verdad. Ver [Modo Wireshark](#modo-wireshark).

Todo el simulador es software: no usa dispositivos físicos ni acceso real a la red. Funciona sin internet.

## Qué se ve en la pantalla

Arriba hay dos pestañas: **Simulador** (la animación de la encapsulación) y **Modo Wireshark** (la captura de esa misma trama). Esta sección describe el Simulador.

- **Barra del PDU**: crece con cada encabezado que se agrega al bajar y se reduce al subir.
- **Pila del emisor y del receptor**: una tarjeta por capa, con su unidad de datos (Datos, Segmento/Datagrama, Paquete, Trama, Bits) y su estado.
- **Medio físico**: los primeros 64 bits de la trama (el resto se omite en pantalla, pero se transmite completo).
- **Detalle de la capa**: campos, volcado hexadecimal y verificaciones de la capa seleccionada.
- **Registro de eventos** y **resultado** final (entregado o descartado, y por qué).
- **Corromper un bit** (aleatorio o en la posición que elijas) y **exportar** la corrida a JSON o texto.
- Atajos: barra espaciadora pausa o reanuda; flechas izquierda y derecha cambian de paso.

## Requisitos

- Python 3.10 o superior
- Un navegador moderno (Chrome, Firefox, Edge, Safari)

No se necesita Node ni compilar nada. El frontend es HTML, CSS y JavaScript puros.

## Instalación y ejecución

Desde la carpeta del proyecto:

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

**Linux o macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Abre <http://127.0.0.1:5000> en el navegador. Para usar otro puerto: `PORT=5056 python app.py` (en PowerShell: `$env:PORT=5056; python app.py`).

El servidor solo escucha en `127.0.0.1`, es decir, solo es accesible desde tu propio equipo.

> Si editas `templates/index.html` con el servidor encendido, reinícialo: Flask guarda la plantilla en caché.

## Estructura del proyecto

```
app.py                  Rutas de Flask y manejo de errores (responde siempre JSON)
capas/
  aplicacion.py         HTTP y DNS: construir y leer mensajes
  transporte.py         TCP (20 bytes) y UDP (8 bytes), con checksum y pseudo-cabecera
  red.py                IPv4 (20 bytes), checksum de cabecera, TTL
  enlace.py             Ethernet II: MAC, EtherType, relleno y FCS (CRC-32)
  fisica.py             Preámbulo + SFD, bits y corrupción de un bit
  modelos.py            Estructuras compartidas (Campo, Capa, Paso, ErrorCapa)
  utilidades.py         Checksum de Internet, CRC-32, conversiones MAC/IP/bits
servicios/
  simulador.py          Orquesta emisor y receptor y valida los datos de entrada
  disector.py           Modo Wireshark: lee los bytes de una trama y arma el árbol de campos
  captura.py            Modo Wireshark: valida la petición, aplica el bit corrompido y arma el .pcap
templates/index.html    Página única
static/css/estilos.css  Estilos (tema claro y oscuro, responsivo desde 360 px)
static/js/
  api.js                Llamadas a la API
  animacion.js          Lista de pasos y reproductor (play, pausa, paso a paso)
  ui.js                 Dibujo de pilas, barra del PDU, detalle y formulario
  wireshark.js          Pestañas, lista de paquetes, árbol, volcado hexadecimal y descarga del .pcap
  main.js               Conecta todo
```

La idea es que cada capa del código sea una capa de la red: `capas/aplicacion.py` sabe de HTTP y DNS, `capas/red.py` solo de IP, y así sucesivamente. `servicios/simulador.py` es el único que las encadena.

## Modo Wireshark

Wireshark es el analizador de paquetes que se usa en la práctica para ver lo que viaja por una red. El Modo Wireshark muestra **la misma trama que acabas de enviar** con la disposición de Wireshark, para que puedas comparar lo que dice la teoría con lo que vería un analista.

### Cómo se usa

1. En la pestaña **Simulador**, envía un mensaje y espera a que termine la corrida (con o sin bit corrompido).
2. Abre la pestaña **Modo Wireshark**. La captura se pide al servidor en ese momento y se reinicia cada vez que reinicias el simulador.
3. Haz clic en un campo del árbol: sus bytes se resaltan en el volcado hexadecimal y en la columna ASCII. También funciona al revés: haz clic en un byte y se selecciona el campo al que pertenece.
4. Con **Incluir FCS en la captura** se agregan los 4 bytes del FCS al final de la trama.
5. **Descargar .pcap** guarda `captura-simulador.pcap`, que se puede abrir en Wireshark.

### Qué muestra

- **Lista de paquetes**: número, tiempo, origen, destino, protocolo, longitud e info (por ejemplo `POST /mensaje HTTP/1.1`). Una trama con errores aparece en rojo, con el estado en texto y no solo en color.
- **Árbol de protocolos**: *Frame*, *Ethernet II*, *Internet Protocol Version 4*, *Transmission Control Protocol* o *User Datagram Protocol*, y *Hypertext Transfer Protocol* o *Domain Name System*. Los nombres de los campos están en inglés a propósito, tal como los escribe Wireshark; cada campo tiene su filtro (`ip.ttl`, `tcp.dstport`...) y una explicación en español en la barra de estado.
- **Volcado hexadecimal**: 16 bytes por fila, con columna ASCII.
- **Checksums**: `[correcto]` o `[incorrecto, debería ser 0x…]` para IPv4, TCP, UDP y FCS.
- **Aviso de la tarjeta de red**: si la trama está dañada se explica que una tarjeta real la descartaría por FCS inválido y Wireshark nunca la vería. Aquí se muestra a propósito para poder estudiar el daño.

### Teclado y accesibilidad

- Pestañas: flechas izquierda y derecha, Inicio y Fin.
- Árbol: flechas arriba y abajo recorren, derecha expande o entra al primer hijo, izquierda contrae o sube al padre, Enter y barra espaciadora alternan, Inicio y Fin van al primero y al último. Hay botones **Expandir todo** y **Contraer todo**.
- Volcado: flechas mueven el cursor byte a byte (arriba y abajo de a 16); Inicio y Fin van al principio y al final de la fila. Un lector de pantalla anuncia el byte, su valor y su campo.
- Las teclas de la vista Wireshark no mueven el simulador (que usa las flechas y la barra espaciadora para sus pasos).

### Qué es igual y qué es distinto frente a Wireshark real

| Aspecto | Este simulador | Wireshark real |
|---|---|---|
| Longitud de la trama de ejemplo | 205 bytes en el simulador; **201** en el Modo Wireshark (205 con *Incluir FCS en la captura*) | Muestra 201: la tarjeta de red verifica y quita el FCS antes de entregar la trama |
| Preámbulo y SFD | Están en la capa física (213 bytes en total) | Nunca los ve: los consume el hardware |
| Trama con FCS incorrecto | Se muestra, marcada como error, para estudiarla | La tarjeta la descarta: **no aparece** en la captura |
| Checksums IPv4, TCP y UDP | Siempre se verifican | Por defecto no los valida y los muestra como `[validation disabled]` (IPv4) o `[unverified]` (TCP/UDP), también por el *checksum offloading*; al activar *Validate the … checksum if possible* los marca como correctos o incorrectos |
| Números de secuencia TCP | Valor crudo (`1001`, `5001`) | Por defecto muestra números **relativos** (empiezan en 1) |
| *Handshake*, retransmisiones, flujo completo | No existen: una sola trama | Los muestra si el tráfico los tiene |
| Tiempo | La lista muestra 0,0001 s entre tramas (valor didáctico); el `.pcap` guarda la hora real de la descarga | Marca de tiempo real de la captura |

### Abrir el `.pcap` en Wireshark real

El archivo usa el formato `pcap` clásico y tipo de enlace Ethernet. Si lo descargaste con **Incluir FCS en la captura** activado, la trama mide 205 bytes. En Wireshark 4.2 el FCS aparece como *Frame check sequence* con el estado *[unverified]*; para que lo marque como correcto o incorrecto activa *Validate the Ethernet checksum if possible* en *Edit → Preferences → Protocols → Ethernet*. Si tu versión mostrara esos 4 bytes como datos, ajusta la opción *Assume packets have FCS* de esa misma página (en la 4.2 es una lista: elige *Always*). Los menús pueden variar según la versión. Sin FCS no hace falta tocar nada.

### Orden de bytes del FCS

En el cable, el CRC-32 de Ethernet se transmite con el byte menos significativo primero (*little-endian*). El simulador lo escribe así (`capas/enlace.py`, función `fcs_en_cable`) y por eso el CRC-32 de la trama completa, FCS incluido, siempre da `0x2144DF1C`. Wireshark muestra ese valor leyendo los bytes de la trama en orden, por eso el FCS que ves en el árbol puede parecer "al revés" respecto del número que calcula el CRC.

## API

Todas las respuestas son JSON, salvo la descarga del `.pcap`. Los errores siempre tienen la forma `{"ok": false, "error": "mensaje en español"}`.

| Método y ruta | Para qué sirve |
|---|---|
| `GET /` | La página |
| `GET /api/protocolos` | Protocolos disponibles y sus valores por defecto |
| `POST /api/encapsular` | Baja el mensaje por las capas del emisor y devuelve la(s) trama(s) en hexadecimal |
| `POST /api/desencapsular` | Recibe las tramas (opcionalmente con un bit corrompido) y sube por las capas del receptor |
| `POST /api/captura` | Modo Wireshark: disecciona las tramas y devuelve la fila, el árbol de campos y el volcado de cada paquete |
| `POST /api/captura/pcap` | Modo Wireshark: lo mismo, pero como archivo `.pcap` para descargar |

### `POST /api/encapsular`

Solo `mensaje` es obligatorio; lo demás tiene valor por defecto.

```json
{
  "protocolo": "HTTP",
  "mensaje": "Hola, ¿cómo estás?",
  "origen":  {"ip": "192.168.1.10", "mac": "AA:BB:CC:00:00:01", "puerto": 50432},
  "destino": {"ip": "192.168.1.20", "mac": "AA:BB:CC:00:00:02", "puerto": 80},
  "mtu": 1500,
  "ttl": 64
}
```

Respuesta (resumida):

```json
{
  "ok": true,
  "parametros": {
    "protocolo": "HTTP", "transporte": "TCP",
    "mensaje": "Hola, ¿cómo estás?", "mensaje_bytes": 21,
    "mtu": 1500, "ttl": 64, "identificacion": 9238,
    "origen":  {"ip": "192.168.1.10", "mac": "AA:BB:CC:00:00:01", "puerto": 50432},
    "destino": {"ip": "192.168.1.20", "mac": "AA:BB:CC:00:00:02", "puerto": 80}
  },
  "emisor": {
    "aplicacion": { "pdu": "Datos",    "bytes_total": 147, "campos": ["..."] },
    "transporte": { "pdu": "Segmento", "bytes_total": 167, "campos": ["..."] },
    "red":        [{ "pdu": "Paquete", "bytes_total": 187, "campos": ["..."] }],
    "enlace":     [{ "pdu": "Trama",   "bytes_total": 205, "campos": ["..."] }],
    "fisica":     [{ "pdu": "Bits",    "bytes_total": 213, "campos": ["..."] }]
  },
  "tramas_hex": ["aabbcc000002aabbcc0000010800450000bb241600004006d2b8c0a8010a..."]
}
```

`aplicacion` y `transporte` son un objeto; `red`, `enlace` y `fisica` son listas con un elemento por trama. Cada capa trae `bytes_encabezado`, `bytes_carga`, `bytes_cola`, `bytes_relleno`, `campos` (con `nombre`, `valor`, `hex`, `bits`, `descripcion`) y una `explicacion`. El campo `identificacion` de IP es aleatorio, por eso cambia entre corridas.

### `POST /api/desencapsular`

```json
{
  "tramas_hex": ["aabbcc000002aabbcc0000010800..."],
  "receptor": {"ip": "192.168.1.20", "mac": "AA:BB:CC:00:00:02"},
  "corrupcion": {"activar": true, "trama": 0, "bit": 312}
}
```

`receptor` y `corrupcion` son opcionales. Sin `receptor`, se usa el mismo destino al que apuntó el emisor. En `corrupcion`, si omites `bit`, se elige uno al azar.

Respuesta cuando todo sale bien (resumida):

```json
{
  "ok": true,
  "entregado": true,
  "mensaje_recuperado": "Hola, ¿cómo estás?",
  "error": null,
  "bit_corrompido": null,
  "receptor": { "fisica": "...", "enlace": "...", "red": "...", "transporte": "...", "aplicacion": "..." },
  "pasos": [
    {"capa": "fisica", "accion": "Reconstruir bytes", "detalle": "1640 bits → 205 bytes de trama.", "resultado": "OK"}
  ]
}
```

Respuesta con el bit 312 corrompido (cae en el número de secuencia de TCP; el FCS lo detecta antes de mirar nada más):

```json
{
  "ok": true,
  "entregado": false,
  "mensaje_recuperado": null,
  "bit_corrompido": {"byte": 39, "campo": "TCP · Número de secuencia", "posicion": 312, "trama": 0},
  "error": {
    "capa": "enlace",
    "codigo": "FCS_INVALIDO",
    "mensaje": "El FCS no coincide: la trama se dañó en el medio y se descarta."
  }
}
```

Una trama descartada no es un error de la petición: la respuesta es `200` con `entregado: false`. Los códigos de error de capa que verás desde la página son `FCS_INVALIDO` (bit corrompido), `MAC_DESTINO_AJENA` y `IP_DESTINO_AJENA` (receptor real distinto) y `APLICACION_DESCONOCIDA` (puerto de destino que no es 80 ni 53). Como el FCS se revisa primero, los códigos `CHECKSUM_IP_INVALIDO`, `CHECKSUM_TCP_INVALIDO` y `CHECKSUM_UDP_INVALIDO` solo aparecen si llamas a la API con una trama armada a mano cuyo FCS sea correcto pero con un checksum interno malo.

### `POST /api/captura`

Recibe las tramas en hexadecimal (las mismas `tramas_hex` que devuelve `/api/encapsular`). Solo `tramas_hex` es obligatorio (de 1 a 50 tramas de 14 a 65 535 bytes).

```json
{
  "tramas_hex": ["aabbcc000002aabbcc0000010800..."],
  "incluir_fcs": false,
  "bit_corrompido": null,
  "trama_corrompida": 0
}
```

- `incluir_fcs` (por defecto `false`): si es `true`, la captura incluye los 4 bytes del FCS. Si es `false` se omiten, como los entrega una tarjeta de red.
- `bit_corrompido` (por defecto `null`): posición del bit que se invierte antes de diseccionar, para ver el daño como lo vería un analista.
- `trama_corrompida` (por defecto `0`): índice de la trama a la que se aplica ese bit.

Respuesta con la trama HTTP de ejemplo, sin FCS (el árbol va resumido; la identificación IP es aleatoria, por eso el checksum cambia entre corridas):

```json
{
  "ok": true,
  "incluir_fcs": false,
  "paquetes": [
    {
      "numero": 1,
      "tiempo": "0.000000",
      "origen": "192.168.1.10",
      "destino": "192.168.1.20",
      "protocolo": "HTTP",
      "longitud": 201,
      "info": "POST /mensaje HTTP/1.1",
      "estado": "ok",
      "corrompida": false,
      "problemas": [],
      "hex": "aabbcc000002aabbcc0000010800450000bb7c94000040067a3ac0a8010a...",
      "arbol": [
        {"titulo": "Frame 1: 201 bytes on wire (1608 bits), 201 bytes captured (1608 bits)", "filtro": "frame", "inicio_byte": 0, "largo_bytes": 201, "explicacion": "...", "hijos": ["..."]},
        {"titulo": "Ethernet II, Src: aa:bb:cc:00:00:01, Dst: aa:bb:cc:00:00:02", "filtro": "eth", "inicio_byte": 0, "largo_bytes": 14, "explicacion": "", "hijos": ["..."]},
        {"titulo": "Internet Protocol Version 4, Src: 192.168.1.10, Dst: 192.168.1.20", "filtro": "ip", "inicio_byte": 14, "largo_bytes": 20, "explicacion": "", "hijos": ["..."]},
        {"titulo": "Transmission Control Protocol, Src Port: 50432, Dst Port: 80, Seq: 1001, Ack: 5001, Len: 147", "filtro": "tcp", "inicio_byte": 34, "largo_bytes": 20, "explicacion": "", "hijos": ["..."]},
        {"titulo": "Hypertext Transfer Protocol", "filtro": "http", "inicio_byte": 54, "largo_bytes": 147, "explicacion": "...", "hijos": ["..."]},
        {"titulo": "Line-based text data: text/plain (1 lines)", "filtro": "data-text-lines", "inicio_byte": 180, "largo_bytes": 21, "explicacion": "", "hijos": ["..."]}
      ]
    }
  ]
}
```

Cada nodo del árbol tiene `titulo`, `filtro` (el nombre del campo en Wireshark), `inicio_byte` y `largo_bytes` (qué bytes de la trama cubre; los campos calculados por Wireshark, como `[TCP Segment Len: 147]`, tienen `largo_bytes: 0`), `explicacion` en español, `hijos` y, en los campos de bits, `bits` con el patrón (`0100 ....`). Por ejemplo:

```json
{"titulo": "Time to Live: 64", "filtro": "ip.ttl", "inicio_byte": 22, "largo_bytes": 1,
 "explicacion": "Tiempo de vida: cada router resta 1; al llegar a 0 se descarta.", "hijos": []}
```

El campo `estado` de cada paquete es `ok` o `error`, y `problemas` lista en español lo que está mal. Con `incluir_fcs: true` la longitud pasa a 205 y el árbol agrega `Frame check sequence: 0x59dae1ad [correcto]`. Con el bit 200 corrompido (cae en el checksum de la cabecera IPv4):

```json
{"estado": "error", "corrompida": true, "longitud": 205,
 "problemas": [
   "Se invirtió un bit de esta trama mientras viajaba por el medio.",
   "El checksum de la cabecera IPv4 no coincide.",
   "El FCS (CRC-32) de la trama no coincide: se dañó en el medio."
 ]}
```

y los nodos dicen `Header Checksum: 0x7aba [incorrecto, debería ser 0x7a3a]` y `Frame check sequence: 0x59dae1ad [incorrecto, debería ser 0x2679d6a2]`. Con DNS (`www.example.com`) la fila es `protocolo: "DNS"`, `info: "Standard query 0x0d5b A www.example.com"` y `longitud: 75` (79 con FCS).

El disector es tolerante: nunca falla por el contenido de la trama. Una trama basura o cortada devuelve `200` con un árbol parcial, `estado: "error"` y en `problemas` el motivo (por ejemplo `EtherType 0xffff (Unknown): el simulador solo interpreta IPv4.`); los bytes que no entiende aparecen como `Data (N bytes)`.

### `POST /api/captura/pcap`

Mismo cuerpo que `/api/captura`. Responde con el archivo, no con JSON:

```
HTTP/1.1 200 OK
Content-Type: application/vnd.tcpdump.pcap
Content-Disposition: attachment; filename="captura-simulador.pcap"
```

Es un archivo `pcap` clásico (24 bytes de cabecera global, y por cada paquete 16 bytes de cabecera de registro más los bytes de la trama). Para la trama HTTP de ejemplo pesa 241 bytes sin FCS y 245 con FCS. La cabecera global es:

```
d4 c3 b2 a1  02 00 04 00  00 00 00 00  00 00 00 00  ff ff 00 00  01 00 00 00
magic        v2.4         zona horaria  precisión    snaplen      Ethernet (1)
```

Las dos rutas aceptan solo `POST`; con otro método responden `405`.

### Errores de la petición

| Código | Cuándo |
|---|---|
| 400 | Datos inválidos (IP, MAC, puerto, MTU, TTL, mensaje vacío o que no cabe en una trama, JSON malformado). En `/api/captura`: `tramas_hex` vacío o con texto no hexadecimal, tramas fuera de 14 a 65 535 bytes, más de 50 tramas, `incluir_fcs` que no sea booleano, bit fuera de la trama |
| 404 / 405 | Ruta inexistente o método no permitido |
| 413 | Cuerpo de más de 1 MB |
| 500 | Error inesperado; siempre con un mensaje genérico, sin traza de Python |

Ejemplo:

```json
{"ok": false, "error": "El mensaje no puede estar vacío."}
```

## Qué se simula y qué no (limitaciones)

Es una **simulación didáctica**, no una pila de red real:

- Protocolos de aplicación: solo **HTTP** (TCP, puerto 80) y **DNS** (UDP, puerto 53).
- Se envía **una sola trama**. El mensaje debe caber en el MTU; no hay fragmentación IP ni segmentación TCP. Una trama recibida con el bit de fragmento activo se rechaza con `FRAGMENTO_NO_SOPORTADO`.
- TCP se muestra como un único segmento con números de secuencia fijos: **no hay *handshake***, ni retransmisión, ni control de flujo. No se manejan opciones TCP ni opciones IP.
- Solo **IPv4** y **Ethernet II**. No hay IPv6, VLAN, ARP ni WiFi.
- No hay router ni switch en el camino: emisor y receptor están en el mismo "cable". Por eso el TTL no se decrementa.
- El medio físico se representa con bits en pantalla; no hay codificación de línea ni señales.
- El receptor se simula en el mismo servidor. Nada sale a la red.

Y sobre el **Modo Wireshark**:

- **No captura tráfico real**: no usa `libpcap` ni interfaces de red. Diseca las tramas que genera el propio simulador (o las que le envíes por la API).
- El disector entiende **Ethernet II, IPv4, TCP, UDP, HTTP (puerto 80) y DNS (puerto 53)**. Todo lo demás (ARP, IPv6, VLAN, otros puertos) aparece como `Data (N bytes)` con un aviso, sin romper la vista.
- Es **una réplica didáctica** de la disposición de Wireshark, no un clon: no hay filtros de visualización, ni *Follow TCP Stream*, ni estadísticas, ni reensamblado de flujos.
- De DNS se interpretan la cabecera y la pregunta (*Queries*). El simulador solo genera consultas; no se interpretan los registros de una respuesta ni los nombres comprimidos.
- Las longitudes de la lista suponen la trama **sin** preámbulo ni SFD y, por defecto, sin FCS, que es lo que entrega una tarjeta de red a Wireshark.

## Relación con los temas de la materia

| Tema del curso | Dónde se ve en el proyecto |
|---|---|
| Modelo OSI | Pilas de 5 capas con la numeración OSI en cada tarjeta (Aplicación 7-6-5, Transporte 4, Red 3, Enlace 2, Física 1) y su unidad de datos (PDU) |
| Modelo TCP/IP | Los mismos protocolos reales: HTTP/DNS, TCP/UDP, IPv4, Ethernet; la capa de aplicación agrupa las capas 5 a 7 de OSI |
| Ethernet 802.3 | `capas/enlace.py`: MAC destino y origen, EtherType, relleno hasta 46 bytes de carga, FCS CRC-32; preámbulo y SFD en `capas/fisica.py` |
| Switch y router (dispositivos) | El panel "Detalle de la capa" indica el dispositivo típico de cada capa (switch en enlace, router en red). No hay dispositivos intermedios simulados |
| Direccionamiento IP y MAC | Formularios de IP y MAC, validación y los campos del encabezado IPv4 y Ethernet; el receptor descarta tramas con MAC o IP ajena |
| Análisis de tráfico con Wireshark | Pestaña **Modo Wireshark**: lista de paquetes, árbol de protocolos y volcado hexadecimal sincronizados; exportación a `.pcap` para abrirlo en Wireshark real (`servicios/disector.py`, `servicios/captura.py`, `static/js/wireshark.js`) |
| Capas y encabezados vistos en un analizador | El árbol de Wireshark recorre Ethernet, IPv4, TCP/UDP y HTTP/DNS; al elegir un campo se ven sus bytes exactos y su filtro (`ip.ttl`, `tcp.dstport`...) |
| Lo que ve y no ve una tarjeta de red | El FCS se verifica y se quita antes de que Wireshark vea la trama: por eso 201 bytes y no 205, y por eso una trama con FCS malo no aparecería en una captura real |
| Detección de errores | Checksum de IPv4, TCP y UDP (RFC 1071) y FCS CRC-32 (transmitido en *little-endian*). Al corromper un bit en el medio, el FCS del enlace lo detecta primero y descarta la trama; en el Modo Wireshark se ven los tres resultados (`[incorrecto, debería ser 0x…]`) |
| MTU | Campo MTU: define cuánto cabe en la trama; un mensaje demasiado grande se rechaza con el máximo permitido |
| DHCP, VLAN, enrutamiento estático y dinámico, cableado estructurado, WiFi, diseño jerárquico | No se simulan; el proyecto se concentra en la encapsulación (ver limitaciones) |

## Licencia

[MIT](LICENSE). Proyecto académico: úsalo y modifícalo libremente para estudiar.
