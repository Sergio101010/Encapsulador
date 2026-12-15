/* ui.js: todo lo que se dibuja en pantalla. No hace peticiones ni conoce el reproductor.
 *
 * Regla de seguridad: el texto que escribe el usuario (y todo lo que viene del servidor) se
 * inserta SIEMPRE con textContent / nodos de texto, nunca con innerHTML.
 */
import { CAPAS, NOMBRES, capaDe } from './animacion.js';

const $ = (id) => document.getElementById(id);

/** Crea un elemento: el texto va con textContent y los hijos se añaden como nodos. */
export function el(etiqueta, { clase, texto, attrs, dataset } = {}, ...hijos) {
  const nodo = document.createElement(etiqueta);
  if (clase) nodo.className = clase;
  if (texto !== undefined) nodo.textContent = texto;
  for (const [clave, valor] of Object.entries(attrs ?? {})) nodo.setAttribute(clave, valor);
  for (const [clave, valor] of Object.entries(dataset ?? {})) nodo.dataset[clave] = valor;
  nodo.append(...hijos.flat().filter((h) => h !== null && h !== undefined && h !== false));
  return nodo;
}

/** Descarga un archivo generado en el navegador (contenido puede ser texto o un Blob). */
export function descargar(nombre, contenido, tipo) {
  const url = URL.createObjectURL(new Blob([contenido], { type: tipo }));
  const enlace = document.createElement('a');
  enlace.href = url;
  enlace.download = nombre;
  document.body.append(enlace);
  enlace.click();
  enlace.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const INFO_CAPAS = {
  aplicacion: { osi: 'OSI 7-6-5', pdu: 'Datos' },
  transporte: { osi: 'OSI 4', pdu: 'Segmento o datagrama' },
  red: { osi: 'OSI 3', pdu: 'Paquete' },
  enlace: { osi: 'OSI 2', pdu: 'Trama' },
  fisica: { osi: 'OSI 1', pdu: 'Bits' },
};

// ===========================================================================
// Alertas y línea de estado
// ===========================================================================
export function mostrarAlerta(texto) {
  const alerta = $('alerta');
  alerta.textContent = texto;
  alerta.hidden = false;
}

export function ocultarAlerta() {
  $('alerta').hidden = true;
}

export function mostrarLectura(texto) {
  $('estado-lectura').textContent = texto;
}

// ===========================================================================
// Formulario
// ===========================================================================
export const DEFECTOS = {
  protocolo: 'HTTP',
  origen: { ip: '192.168.1.10', mac: 'AA:BB:CC:00:00:01', puerto: 50432 },
  destino: { ip: '192.168.1.20', mac: 'AA:BB:CC:00:00:02', puerto: 80 },
  mtu: 1500,
  ttl: 64,
};

// Mismas reglas que el backend (servicios/simulador.py y capas/utilidades.py).
const REGEX_OCTETO = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const REGEX_IP = new RegExp(`^${REGEX_OCTETO}(\\.${REGEX_OCTETO}){3}$`);
const REGEX_MAC = /^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/;
const REGEX_ETIQUETA_DNS = /^[A-Za-z0-9_-]+$/;
const LIMITE_MENSAJE = 100000;

const MSG_IP = 'La dirección IP no es una IPv4 válida. Usa el formato 192.168.1.10.';
const MSG_MAC = 'La dirección MAC no es válida. Usa el formato AA:BB:CC:00:00:01.';
const msgEntero = (nombre, min, max) => `${nombre} debe ser un número entero entre ${min} y ${max}.`;

let protocolos = [];
const tocado = { mensaje: false, puertoDestino: false };

const valorDe = (id) => $(id).value.trim();
const esEntero = (texto, min, max) => /^\d+$/.test(texto) && Number(texto) >= min && Number(texto) <= max;

function validarDominio(texto) {
  const dominio = texto.trim().replace(/\.$/, '');
  if (!dominio) return 'Escribe un nombre de dominio, por ejemplo www.example.com.';
  const etiquetas = dominio.split('.');
  if (etiquetas.some((e) => e === '')) return 'El nombre de dominio tiene una etiqueta vacía (revisa los puntos).';
  const soloAscii = /^[\x00-\x7F]*$/.test(dominio); // eslint-disable-line no-control-regex
  if (soloAscii) {
    if (etiquetas.some((e) => !REGEX_ETIQUETA_DNS.test(e))) {
      return 'Cada etiqueta del dominio solo puede tener letras, números, guiones y guion bajo.';
    }
    if (etiquetas.some((e) => e.length > 63)) return 'Cada etiqueta del dominio puede medir como máximo 63 bytes.';
    if (etiquetas.reduce((suma, e) => suma + e.length + 1, 1) > 255) {
      return 'El nombre de dominio codificado puede medir como máximo 255 bytes.';
    }
  } // con tildes o ñ el servidor lo convierte a punycode y valida el resultado
  return null;
}

function validarMensaje(protocolo, texto) {
  if (protocolo === 'DNS') return validarDominio(texto);
  if (!texto.trim()) return 'El mensaje no puede estar vacío.';
  if ([...texto].length > LIMITE_MENSAJE) return `El mensaje es demasiado largo (máximo ${LIMITE_MENSAJE} caracteres).`;
  return null;
}

export function mostrarError(id, texto) {
  const campo = $(id);
  const error = $(`error-${id}`);
  if (!campo || !error) return;
  error.textContent = texto ?? '';
  error.hidden = !texto;
  campo.setAttribute('aria-invalid', texto ? 'true' : 'false');
}

const IDS_CAMPOS = [
  'mensaje', 'ip-origen', 'mac-origen', 'puerto-origen', 'ip-destino', 'mac-destino',
  'puerto-destino', 'mtu', 'ttl', 'ip-receptor', 'mac-receptor', 'bit-posicion',
];

export function limpiarErrores() {
  IDS_CAMPOS.forEach((id) => mostrarError(id, null));
}

/** Lee y valida el formulario. Devuelve { valido, cuerpo, receptor, errores }. */
export function validarFormulario() {
  const errores = {};
  const protocolo = $('protocolo').value;
  const mensaje = $('mensaje').value;
  const mensajeError = validarMensaje(protocolo, mensaje);
  if (mensajeError) errores.mensaje = mensajeError;

  for (const lado of ['origen', 'destino']) {
    if (!REGEX_IP.test(valorDe(`ip-${lado}`))) errores[`ip-${lado}`] = MSG_IP;
    if (!REGEX_MAC.test(valorDe(`mac-${lado}`))) errores[`mac-${lado}`] = MSG_MAC;
    if (!esEntero(valorDe(`puerto-${lado}`), 1, 65535)) {
      errores[`puerto-${lado}`] = msgEntero(`El puerto de ${lado === 'origen' ? 'origen' : 'destino'}`, 1, 65535);
    }
  }
  if (!esEntero(valorDe('mtu'), 68, 1500)) errores.mtu = msgEntero('La MTU', 68, 1500);
  if (!esEntero(valorDe('ttl'), 1, 255)) errores.ttl = msgEntero('El TTL', 1, 255);

  // El receptor real es opcional: vacío significa "el mismo que el destino".
  if (valorDe('ip-receptor') && !REGEX_IP.test(valorDe('ip-receptor'))) errores['ip-receptor'] = MSG_IP;
  if (valorDe('mac-receptor') && !REGEX_MAC.test(valorDe('mac-receptor'))) errores['mac-receptor'] = MSG_MAC;

  const corrupcion = leerCorrupcion();
  if (corrupcion.activar && corrupcion.modo === 'posicion' && !/^\d+$/.test(valorDe('bit-posicion'))) {
    errores['bit-posicion'] = 'La posición del bit debe ser un número entero mayor o igual que 0.';
  }

  limpiarErrores();
  Object.entries(errores).forEach(([id, texto]) => mostrarError(id, texto));
  const primero = IDS_CAMPOS.find((id) => errores[id]);
  if (primero) $(primero).focus();

  const receptor = {
    ip: valorDe('ip-receptor') || valorDe('ip-destino'),
    mac: valorDe('mac-receptor') || valorDe('mac-destino'),
  };
  const cuerpo = {
    protocolo,
    mensaje,
    origen: { ip: valorDe('ip-origen'), mac: valorDe('mac-origen'), puerto: Number(valorDe('puerto-origen')) },
    destino: { ip: valorDe('ip-destino'), mac: valorDe('mac-destino'), puerto: Number(valorDe('puerto-destino')) },
    mtu: Number(valorDe('mtu')),
    ttl: Number(valorDe('ttl')),
  };
  return { valido: !primero, cuerpo, receptor, errores };
}

/** Ajusta etiqueta, ayuda, mensaje de ejemplo y puerto según el protocolo elegido. */
export function aplicarProtocolo(nombre) {
  const proto = protocolos.find((p) => p.protocolo === nombre);
  if (!proto) return;
  $('etiqueta-mensaje').textContent = proto.etiqueta_mensaje;
  if (!tocado.mensaje) $('mensaje').value = proto.ejemplo;
  if (!tocado.puertoDestino) $('puerto-destino').value = String(proto.puerto_destino);
  $('transporte-protocolo').textContent = proto.transporte;
  actualizarAyudaMensaje();
}

export function actualizarAyudaMensaje() {
  const texto = $('mensaje').value;
  const bytes = new TextEncoder().encode(texto).length;
  const caracteres = [...texto].length;
  const nota = $('protocolo').value === 'DNS'
    ? 'Los nombres con tildes o ñ viajan como punycode (xn--...).'
    : 'Las tildes y la ñ ocupan 2 bytes: la longitud se cuenta en bytes.';
  $('ayuda-mensaje').textContent = `${caracteres} caracteres, ${bytes} bytes en UTF-8. ${nota}`;
}

export function llenarFormulario() {
  $('protocolo').value = DEFECTOS.protocolo;
  for (const lado of ['origen', 'destino']) {
    $(`ip-${lado}`).value = DEFECTOS[lado].ip;
    $(`mac-${lado}`).value = DEFECTOS[lado].mac;
    $(`puerto-${lado}`).value = String(DEFECTOS[lado].puerto);
  }
  $('mtu').value = String(DEFECTOS.mtu);
  $('ttl').value = String(DEFECTOS.ttl);
  $('ip-receptor').value = '';
  $('mac-receptor').value = '';
}

export function restablecerFormulario() {
  tocado.mensaje = false;
  tocado.puertoDestino = false;
  llenarFormulario();
  limpiarErrores();
  aplicarProtocolo(DEFECTOS.protocolo);
}

/** Rellena el selector de protocolos y deja el formulario con sus valores por defecto. */
export function iniciarFormulario(lista) {
  protocolos = lista;
  const selector = $('protocolo');
  selector.replaceChildren(...lista.map((p) => el('option', { texto: `${p.protocolo} (sobre ${p.transporte})`, attrs: { value: p.protocolo } })));
  $('mensaje').addEventListener('input', () => { tocado.mensaje = true; actualizarAyudaMensaje(); });
  $('puerto-destino').addEventListener('input', () => { tocado.puertoDestino = true; });
  selector.addEventListener('change', () => aplicarProtocolo(selector.value));
  restablecerFormulario();
}

// ===========================================================================
// Corrupción de un bit
// ===========================================================================
export function leerCorrupcion() {
  const activar = $('corromper').checked;
  const modo = document.querySelector('input[name="modo-bit"]:checked')?.value ?? 'aleatorio';
  return { activar, modo, posicion: Number($('bit-posicion').value) };
}

export function sincronizarOpcionesBit() {
  const { activar, modo } = leerCorrupcion();
  $('opciones-bit').hidden = !activar;
  $('bit-posicion').disabled = !(activar && modo === 'posicion');
}

/** Cuando se conoce el tamaño de la trama se indica el rango válido de la posición. */
export function configurarMaxBit(totalBits) {
  const entrada = $('bit-posicion');
  if (totalBits) {
    entrada.max = String(totalBits - 1);
    $('ayuda-bit').textContent = `Bit 0 es el primer bit de la MAC destino. Esta trama tiene ${totalBits} bits (0 a ${totalBits - 1}).`;
  } else {
    entrada.removeAttribute('max');
    $('ayuda-bit').textContent = 'Bit 0 es el primer bit de la MAC destino. El rango válido se conoce al enviar.';
  }
}

// ===========================================================================
// Escenario: pilas de capas (una "unidad de rack" por capa)
// ===========================================================================
export function construirEscenario(alSeleccionar) {
  for (const lado of ['emisor', 'receptor']) {
    const lista = $(`pila-${lado}`);
    lista.replaceChildren(...CAPAS.map((capa) => {
      const boton = el('button', { clase: 'unidad-boton', attrs: { type: 'button', 'aria-pressed': 'false' } },
        el('span', { clase: 'unidad-nombre', texto: NOMBRES[capa] }),
        el('span', { clase: 'unidad-osi', texto: INFO_CAPAS[capa].osi }),
        el('span', { clase: 'unidad-pdu', texto: `PDU: ${INFO_CAPAS[capa].pdu}` }),
        el('span', { clase: 'unidad-estado' }, el('span', { clase: 'icono', attrs: { 'aria-hidden': 'true' } }), el('span', { clase: 'unidad-estado-texto' })));
      boton.addEventListener('click', () => alSeleccionar(lado, capa));
      return el('li', { clase: `unidad capa-${capa}`, dataset: { lado, capa, estado: lado === 'emisor' ? 'pendiente' : 'espera', actual: 'false' } }, boton);
    }));
  }
}

function etiquetaEstado(lado, estado, actual) {
  if (lado === 'emisor') {
    if (estado === 'hecha') return actual ? { icono: '…', texto: 'Encapsulando' } : { icono: '✔', texto: 'Encapsulada' };
    return { icono: '', texto: 'Pendiente' };
  }
  return {
    espera: { icono: '', texto: 'En espera' },
    pendiente: { icono: '', texto: 'Pendiente' },
    ok: { icono: '✔', texto: 'Verificada' },
    error: { icono: '✖', texto: 'Error: se descarta' },
    noAlcanzada: { icono: '', texto: 'No alcanzada' },
  }[estado];
}

function capaDeLado(lado, id, envio, recep) {
  if (lado === 'emisor') return envio ? capaDe(envio, id) : null;
  const capa = recep?.receptor?.[id];
  return (Array.isArray(capa) ? capa[0] : capa) ?? null;
}

export function renderPilas(estadoCapas, envio, recep, seleccion) {
  for (const lado of ['emisor', 'receptor']) {
    for (const capa of CAPAS) {
      const item = document.querySelector(`.unidad[data-lado="${lado}"][data-capa="${capa}"]`);
      const { estado, actual } = estadoCapas[lado][capa];
      const elegida = seleccion?.lado === lado && seleccion?.capa === capa;
      item.dataset.estado = estado;
      item.dataset.actual = String(actual);
      item.dataset.seleccionada = String(elegida);
      item.querySelector('button').setAttribute('aria-pressed', String(elegida));
      const etiqueta = etiquetaEstado(lado, estado, actual);
      item.querySelector('.icono').textContent = etiqueta.icono;
      item.querySelector('.unidad-estado-texto').textContent = etiqueta.texto;
      const visible = lado === 'emisor' ? estado === 'hecha' : estado === 'ok' || estado === 'error';
      const datos = visible ? capaDeLado(lado, capa, envio, recep) : null;
      item.querySelector('.unidad-pdu').textContent = datos
        ? `${datos.pdu}: ${datos.bytes_total} bytes`
        : `PDU: ${INFO_CAPAS[capa].pdu}`;
    }
  }
}

// ===========================================================================
// Medio físico: los primeros bits de la trama
// ===========================================================================
const BITS_ANIMADOS = 64;
let bitsVisibles = [];
let totalBitsTrama = 0;
let ultimoVisible = -1;

/** Prepara la franja de bits: preámbulo y SFD resumidos y los primeros 64 bits de la trama. */
export function prepararMedio(envio) {
  const contenedor = $('bits');
  contenedor.replaceChildren();
  bitsVisibles = [];
  ultimoVisible = -1;
  if (!envio) {
    totalBitsTrama = 0;
    return;
  }
  const bitsTotales = capaDe(envio, 'fisica').bits; // preámbulo + SFD (64 bits) + trama
  const trama = bitsTotales.slice(64);
  totalBitsTrama = trama.length;
  const mostrados = Math.min(BITS_ANIMADOS, trama.length);

  contenedor.append(el('span', { clase: 'bits-previo', texto: 'Preámbulo 7 × 0xAA y SFD 0xAB (64 bits)' }));
  const grupos = el('span', { clase: 'bits-grupos' });
  for (let inicio = 0; inicio < mostrados; inicio += 8) {
    const byte = Math.floor(inicio / 8);
    const grupo = el('span', { clase: `bits-byte ${byte < 6 ? 'es-destino' : 'es-origen'}` });
    for (let i = inicio; i < Math.min(inicio + 8, mostrados); i++) {
      const bit = el('span', { clase: 'bit', texto: trama[i], dataset: { valor: trama[i], visible: 'false' } });
      bitsVisibles.push(bit);
      grupo.append(bit);
    }
    grupos.append(grupo);
  }
  contenedor.append(grupos);
  if (totalBitsTrama > mostrados) {
    contenedor.append(el('span', { clase: 'bits-resto', texto: `… y ${totalBitsTrama - mostrados} bits más` }));
  }
}

function textoMedio(estado, ruido) {
  if (estado === 'inactivo') return 'El medio está en silencio hasta que el emisor transmita.';
  const base = estado === 'viaje'
    ? `Transmitiendo ${totalBitsTrama} bits de trama.`
    : `Se transmitieron ${totalBitsTrama} bits de trama (se muestran los primeros ${Math.min(BITS_ANIMADOS, totalBitsTrama)}).`;
  return ruido ? `${base} Ruido: se invirtió el bit ${ruido.posicion} (${ruido.campo}).` : base;
}

/** Muestra el estado del medio: 'inactivo', 'viaje' (con progreso 0 a 1) o 'completo'. */
export function renderMedio(estado, progreso, ruido) {
  const medio = $('medio');
  medio.dataset.estado = estado;
  const cantidad = estado === 'inactivo' ? 0 : estado === 'completo' ? bitsVisibles.length : Math.floor(progreso * bitsVisibles.length);
  if (cantidad !== ultimoVisible) {
    bitsVisibles.forEach((bit, i) => { bit.dataset.visible = String(i < cantidad); });
    ultimoVisible = cantidad;
  }
  bitsVisibles.forEach((bit) => {
    bit.dataset.invertido = 'false';
    bit.textContent = bit.dataset.valor;
  });
  if (ruido && ruido.posicion < bitsVisibles.length) {
    const bit = bitsVisibles[ruido.posicion];
    bit.dataset.invertido = 'true';
    bit.textContent = bit.dataset.valor === '0' ? '1' : '0';
  }
  $('medio-texto').textContent = textoMedio(estado, ruido);
}

// ===========================================================================
// Barra del PDU: bloques que crecen al bajar y se encogen al subir
// ===========================================================================
const BLOQUES = [
  { id: 'preambulo', parte: 'preambulo', capa: 'fisica', nombre: 'Preámbulo y SFD', corto: 'Pre' },
  { id: 'macDst', parte: 'cabEnlace', capa: 'enlace', nombre: 'MAC destino', corto: 'Dst' },
  { id: 'macOrg', parte: 'cabEnlace', capa: 'enlace', nombre: 'MAC origen', corto: 'Org' },
  { id: 'tipo', parte: 'cabEnlace', capa: 'enlace', nombre: 'EtherType (tipo)', corto: 'Tipo' },
  { id: 'ip', parte: 'red', capa: 'red', nombre: 'Encabezado IPv4', corto: 'IP' },
  { id: 'l4', parte: 'transporte', capa: 'transporte', nombre: 'Encabezado TCP o UDP', corto: 'TCP/UDP' },
  { id: 'app', parte: 'cabApp', capa: 'aplicacion', nombre: 'Cabecera de aplicación', corto: 'App' },
  { id: 'datos', parte: 'datos', capa: 'aplicacion', nombre: 'Datos', corto: 'Datos' },
  { id: 'relleno', parte: 'relleno', capa: 'enlace', nombre: 'Relleno (PAD)', corto: 'Relleno' },
  { id: 'fcs', parte: 'colaEnlace', capa: 'enlace', nombre: 'FCS (CRC-32)', corto: 'FCS' },
];

export function construirDiagrama() {
  $('barra-pdu').replaceChildren(...BLOQUES.map((b) => el('span', {
    clase: `bloque capa-${b.capa} bloque-${b.id}`,
    dataset: { id: b.id, presente: 'false' },
    attrs: { title: b.nombre },
  }, el('span', { clase: 'bloque-texto', texto: b.corto }))));
  $('leyenda-pdu').replaceChildren(...BLOQUES.map((b) => el('li', {
    clase: `leyenda-item capa-${b.capa}`,
    dataset: { id: b.id },
    attrs: { hidden: '' },
  // La muestra repite la etiqueta que lleva el bloque en la barra, así se identifica cada uno.
  }, el('span', { clase: `muestra bloque-${b.id}`, texto: b.corto, attrs: { 'aria-hidden': 'true' } }),
  el('span', { texto: b.nombre }),
  el('span', { clase: 'leyenda-bytes' }))));
}

/** `partes`: qué existe ahora; `tam`: bytes de cada bloque; `nombre`: nombre del PDU actual. */
export function renderDiagrama(partes, tam, nombre) {
  let total = 0;
  const presentes = [];
  for (const b of BLOQUES) {
    const bytes = partes && tam && partes[b.parte] ? tam[b.id] : 0;
    const bloque = $('barra-pdu').querySelector(`[data-id="${b.id}"]`);
    const leyenda = $('leyenda-pdu').querySelector(`[data-id="${b.id}"]`);
    bloque.style.setProperty('--bytes', String(bytes));
    bloque.dataset.presente = String(bytes > 0);
    leyenda.hidden = bytes === 0;
    leyenda.querySelector('.leyenda-bytes').textContent = `${bytes} ${bytes === 1 ? 'byte' : 'bytes'}`;
    total += bytes;
    if (bytes > 0) presentes.push(`${b.nombre} ${bytes}`);
  }
  const resumen = $('pdu-resumen');
  resumen.textContent = total
    ? `${nombre}: ${total} bytes`
    : 'Todavía no hay datos. Pulsa Enviar.';
  $('barra-pdu').setAttribute('aria-label', total ? `${nombre}, ${total} bytes: ${presentes.join(', ')}` : 'Barra del PDU vacía');
}

// ===========================================================================
// Detalle de la capa seleccionada
// ===========================================================================
const FILAS_INICIALES = 14; // filas de 16 bytes que se muestran al principio
const BYTES_FINALES = 32; // y los últimos bytes (ahí está el FCS)

function volcadoHex(capa) {
  const bytes = capa.hex.split(' ');
  const total = bytes.length;
  const clase = (i) => {
    if (i < capa.bytes_encabezado) return 'h-cabecera';
    if (capa.bytes_cola && i >= total - capa.bytes_cola) return 'h-cola';
    if (capa.bytes_relleno && i >= total - capa.bytes_cola - capa.bytes_relleno) return 'h-relleno';
    return 'h-carga';
  };
  const fila = (inicio) => {
    const celdas = [];
    for (let i = inicio; i < Math.min(inicio + 16, total); i++) {
      celdas.push(el('span', { clase: clase(i), texto: bytes[i] }), ' ');
    }
    return el('div', { clase: 'fila-hex' }, el('span', { clase: 'desplazamiento', texto: inicio.toString(16).padStart(4, '0') }), el('span', { clase: 'bytes-hex' }, celdas));
  };
  const filas = [];
  const filasTotales = Math.ceil(total / 16);
  if (total <= (FILAS_INICIALES + 2) * 16) {
    for (let f = 0; f < filasTotales; f++) filas.push(fila(f * 16));
  } else {
    for (let f = 0; f < FILAS_INICIALES; f++) filas.push(fila(f * 16));
    const inicioFinal = Math.max(FILAS_INICIALES * 16, Math.floor((total - BYTES_FINALES) / 16) * 16);
    filas.push(el('div', { clase: 'fila-hex omitidas', texto: `… ${inicioFinal - FILAS_INICIALES * 16} bytes omitidos …` }));
    for (let inicio = inicioFinal; inicio < total; inicio += 16) filas.push(fila(inicio));
  }
  // tabindex="0": en pantallas angostas el volcado se desplaza y debe poder usarse con el teclado.
  return el('div', { clase: 'volcado', attrs: { role: 'region', tabindex: '0', 'aria-label': `Volcado hexadecimal de ${total} bytes (desplazable)` } }, filas);
}

function tablaCampos(capa) {
  const etiquetas = ['Campo', 'Valor', 'Hex', 'Bits', 'Tamaño', 'Qué hace'];
  const cuerpo = capa.campos.map((c) => el('tr', {},
    el('th', { attrs: { scope: 'row' }, dataset: { etiqueta: etiquetas[0] }, texto: c.nombre }),
    el('td', { dataset: { etiqueta: etiquetas[1] }, texto: c.valor }),
    el('td', { clase: 'dato', dataset: { etiqueta: etiquetas[2] }, texto: c.hex }),
    el('td', { clase: 'dato', dataset: { etiqueta: etiquetas[3] }, texto: c.bits ?? 'más de 64 bits' }),
    el('td', { dataset: { etiqueta: etiquetas[4] }, texto: `${c.tamano_bits} bits` }),
    el('td', { dataset: { etiqueta: etiquetas[5] }, texto: c.descripcion })));
  return el('div', { clase: 'tabla-envoltorio', attrs: { tabindex: '0', role: 'region', 'aria-label': 'Campos de la capa (desplazable)' } },
    el('table', { clase: 'tabla-campos' },
      el('thead', {}, el('tr', {}, etiquetas.map((t) => el('th', { attrs: { scope: 'col' }, texto: t })))),
      el('tbody', {}, cuerpo)));
}

function listaVerificaciones(pasos) {
  if (!pasos.length) return null;
  return el('div', { clase: 'verificaciones' },
    el('h4', { texto: 'Verificaciones de esta capa' }),
    el('ul', {}, pasos.map((p) => {
      const ok = p.resultado === 'OK';
      return el('li', { clase: ok ? 'ok' : 'error' },
        el('span', { clase: 'icono', attrs: { 'aria-hidden': 'true' }, texto: ok ? '✔' : '✖' }),
        el('span', { clase: 'palabra', texto: ok ? 'Correcto:' : 'Error:' }),
        el('span', { texto: ` ${p.accion}. ${p.detalle}` }));
    })));
}

export function renderDetalle(seleccion, envio, recep) {
  const cont = $('detalle');
  cont.replaceChildren();
  if (!envio) {
    cont.append(el('p', { clase: 'vacio', texto: 'Pulsa Enviar para ver, capa por capa, qué agrega o verifica cada una. Después puedes hacer clic en cualquier capa.' }));
    return;
  }
  const lado = seleccion?.lado ?? 'emisor';
  const id = seleccion?.capa ?? 'aplicacion';
  cont.dataset.capa = id;
  const capa = capaDeLado(lado, id, envio, recep);
  const pasosRx = lado === 'receptor' ? (recep?.pasos ?? []).filter((p) => p.capa === id && !p.accion.startsWith('Ruido')) : [];

  cont.append(el('h3', { texto: `Capa de ${NOMBRES[id].toLowerCase()} del ${lado}` }));
  if (!capa) {
    const motivo = lado === 'receptor' && !recep
      ? 'El receptor todavía no recibió la trama.'
      : 'Esta capa no llegó a ejecutarse en el receptor.';
    cont.append(...[el('p', { clase: 'vacio', texto: motivo }), listaVerificaciones(pasosRx)].filter(Boolean));
    return;
  }
  // Los elementos nulos (sin relleno, sin verificaciones) se descartan: append() los pintaría como "null".
  cont.append(...[
    el('dl', { clase: 'ficha' },
      el('div', {}, el('dt', { texto: 'Modelo OSI' }), el('dd', { texto: INFO_CAPAS[id].osi.replace('OSI ', 'capa ') })),
      el('div', {}, el('dt', { texto: 'Unidad de datos' }), el('dd', { texto: capa.pdu })),
      el('div', {}, el('dt', { texto: 'Dispositivo típico' }), el('dd', { texto: capa.dispositivo })),
      el('div', {}, el('dt', { texto: 'Tamaño' }), el('dd', { texto: `${capa.bytes_total} bytes (encabezado ${capa.bytes_encabezado}, carga ${capa.bytes_carga}${capa.bytes_cola ? `, cola ${capa.bytes_cola}` : ''}${capa.bytes_relleno ? `, relleno ${capa.bytes_relleno}` : ''})` }))),
    el('p', { clase: 'explicacion', texto: capa.explicacion }),
    listaVerificaciones(pasosRx),
    tablaCampos(capa),
    el('h4', { texto: 'Volcado hexadecimal del PDU' }),
    el('ul', { clase: 'leyenda-hex' },
      el('li', { clase: 'h-cabecera', texto: 'Encabezado' }),
      el('li', { clase: 'h-carga', texto: 'Carga' }),
      capa.bytes_relleno ? el('li', { clase: 'h-relleno', texto: 'Relleno' }) : null,
      capa.bytes_cola ? el('li', { clase: 'h-cola', texto: 'Cola (FCS)' }) : null),
    volcadoHex(capa)].filter(Boolean));
}

// ===========================================================================
// Registro de eventos
// ===========================================================================
let entradasMostradas = 0;

function entradaRegistro(entrada) {
  const icono = { ok: '✔', error: '✖', info: '' }[entrada.tipo];
  return el('li', { clase: `registro-${entrada.tipo}` },
    icono ? el('span', { clase: 'icono', attrs: { 'aria-hidden': 'true' }, texto: icono }) : null,
    el('span', { texto: entrada.texto }));
}

/** Deja en el registro exactamente las entradas indicadas (agrega o quita las que sobran). */
export function sincronizarRegistro(entradas) {
  const lista = $('registro');
  while (entradasMostradas > entradas.length) {
    lista.lastElementChild?.remove();
    entradasMostradas -= 1;
  }
  while (entradasMostradas < entradas.length) {
    lista.append(entradaRegistro(entradas[entradasMostradas]));
    entradasMostradas += 1;
  }
  const contenedor = $('contenedor-registro');
  contenedor.scrollTop = contenedor.scrollHeight;
}

export function vaciarRegistro() {
  $('registro').replaceChildren();
  entradasMostradas = 0;
}

// ===========================================================================
// Resultado final
// ===========================================================================
export function renderResultado(final) {
  const cont = $('resultado');
  cont.replaceChildren();
  if (!final) {
    cont.dataset.estado = 'espera';
    cont.append(el('p', { clase: 'vacio', texto: 'El resultado aparece cuando el mensaje termina de subir por las capas del receptor.' }));
    return;
  }
  if (final.entregado) {
    const igual = final.mensaje === final.original;
    const bytes = new TextEncoder().encode(final.mensaje).length;
    cont.dataset.estado = 'ok';
    cont.append(
      el('h3', {}, el('span', { clase: 'icono', attrs: { 'aria-hidden': 'true' }, texto: '✔' }), el('span', { texto: ' Mensaje entregado' })),
      el('p', { texto: 'La aplicación del receptor recuperó este mensaje:' }),
      el('blockquote', { texto: final.mensaje }),
      el('p', { clase: igual ? 'comparacion ok' : 'comparacion error', texto: igual
        ? `Comparación: es idéntico al original (${[...final.mensaje].length} caracteres, ${bytes} bytes).`
        : 'Comparación: no coincide con el mensaje original.' }));
    return;
  }
  cont.dataset.estado = 'error';
  cont.append(
    el('h3', {}, el('span', { clase: 'icono', attrs: { 'aria-hidden': 'true' }, texto: '✖' }), el('span', { texto: ' Mensaje no entregado' })),
    el('p', { texto: `La capa de ${NOMBRES[final.error.capa].toLowerCase()} del receptor descartó la trama.` }),
    el('p', { clase: 'causa', texto: final.error.mensaje }),
    el('p', { clase: 'ayuda', texto: `Código del error: ${final.error.codigo}. Revisa el registro y el detalle de esa capa para ver qué verificación falló.` }));
}

// ===========================================================================
// Controles
// ===========================================================================
/** Mientras se espera la respuesta del servidor se bloquean los botones que lo vuelven a llamar. */
export function marcarCargando(cargando) {
  $('btn-enviar').disabled = cargando;
  $('btn-siguiente').disabled = cargando;
  $('mesa').setAttribute('aria-busy', String(cargando));
}

export function renderControles({ estado, indice, total, hayDatos }) {
  const esperando = estado === 'esperando';
  const bloqueado = esperando || estado === 'error';
  $('btn-anterior').disabled = bloqueado || indice <= 0;
  $('btn-siguiente').disabled = bloqueado || estado === 'terminado';
  const reproduciendo = estado === 'reproduciendo' || (esperando && estado !== 'terminado');
  $('btn-pausa').textContent = reproduciendo && estado === 'reproduciendo' ? 'Pausar' : 'Reanudar';
  $('btn-pausa').disabled = estado === 'inactivo' || estado === 'terminado' || estado === 'error';
  $('btn-reiniciar').disabled = estado === 'inactivo';
  $('btn-json').disabled = !hayDatos;
  $('btn-txt').disabled = !hayDatos;
  $('escenario').setAttribute('aria-busy', String(esperando));
  $('mesa').dataset.estado = estado;
  void total;
}
