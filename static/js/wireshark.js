/* wireshark.js: la vista "Modo Wireshark" (lista de paquetes, árbol de protocolos y bytes).
 *
 * No calcula nada de redes: el servidor ya disecciona la trama (POST /api/captura). Aquí solo se
 * dibuja y se sincroniza lo que el usuario elige: nodo del árbol ↔ bytes del volcado.
 * Todo texto que viene del servidor se inserta con textContent (vía el()), nunca con innerHTML.
 */
import * as api from './api.js';
import { descargar, el } from './ui.js';

const $ = (id) => document.getElementById(id);

const VISTAS = ['simulador', 'wireshark'];
const BYTES_POR_FILA = 16;
const COLORES_FILA = { HTTP: 'http', DNS: 'dns', TCP: 'tcp', UDP: 'udp' };
const AVISO_CORRUPTA =
  'En una red real la tarjeta de red descartaría esta trama por FCS inválido y Wireshark no la vería. Aquí se muestra para que estudies el daño.';

const estado = {
  peticion: null, // qué capturar: tramas y bit corrompido (lo arma main.js)
  pendiente: false, // hay una petición que todavía no se ha pedido al servidor
  idPeticion: 0, // descarta respuestas viejas
  incluirFcs: false,
  paquetes: [],
  indice: 0, // paquete elegido en la lista
  nodos: [], // todos los nodos del árbol del paquete elegido, en orden de aparición
  seleccionado: null,
  bytesHex: [], // un <span> por byte en la columna hexadecimal
  bytesAscii: [], // y otro en la columna ASCII
  marcados: null, // [inicio, fin) de los bytes resaltados
  cursor: 0, // byte del cursor del teclado en el volcado
};

// ===========================================================================
// Pestañas: Simulador | Modo Wireshark
// ===========================================================================
const vistaActiva = () => !$('vista-wireshark').hidden;

function activarVista(nombre, { enfocar = false } = {}) {
  for (const id of VISTAS) {
    const activa = id === nombre;
    const pestana = $(`pestana-${id}`);
    pestana.setAttribute('aria-selected', String(activa));
    pestana.tabIndex = activa ? 0 : -1;
    $(`vista-${id}`).hidden = !activa;
    if (activa && enfocar) pestana.focus();
  }
  if (nombre === 'wireshark' && estado.pendiente) cargar();
}

function iniciarPestanas() {
  VISTAS.forEach((id, posicion) => {
    const pestana = $(`pestana-${id}`);
    pestana.addEventListener('click', () => activarVista(id));
    pestana.addEventListener('keydown', (e) => {
      const destinos = {
        ArrowRight: VISTAS[(posicion + 1) % VISTAS.length],
        ArrowLeft: VISTAS[(posicion + VISTAS.length - 1) % VISTAS.length],
        Home: VISTAS[0],
        End: VISTAS[VISTAS.length - 1],
      };
      if (!(e.key in destinos)) return;
      e.preventDefault();
      activarVista(destinos[e.key], { enfocar: true });
    });
  });
}

// ===========================================================================
// Comunicación con el servidor
// ===========================================================================
const cuerpoPeticion = () => ({ ...estado.peticion, incluir_fcs: estado.incluirFcs });

function mostrarError(texto) {
  const aviso = $('ws-error');
  aviso.textContent = texto;
  aviso.hidden = false;
}

function ocultarError() {
  $('ws-error').hidden = true;
}

async function cargar() {
  if (!estado.peticion) return;
  const id = ++estado.idPeticion;
  estado.pendiente = false;
  ocultarError();
  try {
    const respuesta = await api.capturar(cuerpoPeticion());
    if (id !== estado.idPeticion) return;
    estado.paquetes = respuesta.paquetes;
    mostrarCaptura();
  } catch (error) {
    if (id === estado.idPeticion) mostrarError(error.message);
  }
}

/** Main.js avisa cuando la trama ya pasó por el medio. La captura se pide al abrir la vista. */
export function prepararCaptura(peticion) {
  estado.peticion = peticion;
  estado.indice = 0;
  estado.pendiente = true;
  estado.idPeticion += 1;
  if (vistaActiva()) cargar();
}

export function limpiarCaptura() {
  Object.assign(estado, { peticion: null, pendiente: false, paquetes: [], indice: 0, seleccionado: null, nodos: [] });
  estado.idPeticion += 1;
  ocultarError();
  $('ws-captura').hidden = true;
  $('ws-vacio').hidden = false;
  for (const id of ['ws-pcap', 'ws-expandir', 'ws-contraer']) $(id).disabled = true;
}

async function descargarPcap() {
  if (!estado.peticion) return;
  const boton = $('ws-pcap');
  boton.disabled = true;
  ocultarError();
  try {
    const archivo = await api.descargarPcap(cuerpoPeticion());
    descargar('captura-simulador.pcap', archivo, 'application/vnd.tcpdump.pcap');
  } catch (error) {
    mostrarError(error.message);
  } finally {
    boton.disabled = !estado.peticion;
  }
}

function mostrarCaptura() {
  $('ws-vacio').hidden = true;
  $('ws-captura').hidden = false;
  for (const id of ['ws-pcap', 'ws-expandir', 'ws-contraer']) $(id).disabled = false;
  renderLista();
  elegirPaquete(Math.min(estado.indice, estado.paquetes.length - 1));
}

// ===========================================================================
// Lista de paquetes
// ===========================================================================
function renderLista() {
  const filas = estado.paquetes.map((p, i) => {
    const marca = p.estado === 'error'
      ? [el('span', { texto: '✖ ', attrs: { 'aria-hidden': 'true' } }), el('span', { clase: 'visible-solo-lectores', texto: 'Con errores: ' })]
      : null;
    return el(
      'tr',
      {
        clase: 'ws-fila',
        dataset: { color: COLORES_FILA[p.protocolo] ?? 'otro', estado: p.estado, indice: String(i) },
        attrs: { 'aria-selected': 'false', tabindex: '-1' },
      },
      el('td', { texto: String(p.numero) }),
      el('td', { texto: p.tiempo }),
      el('td', { texto: p.origen }),
      el('td', { texto: p.destino }),
      el('td', { texto: p.protocolo }),
      el('td', { texto: String(p.longitud) }),
      el('td', { clase: 'ws-info' }, marca, p.info),
    );
  });
  $('ws-lista-cuerpo').replaceChildren(...filas);
}

function elegirPaquete(indice, { enfocar = false } = {}) {
  estado.indice = indice;
  const filas = [...$('ws-lista-cuerpo').children];
  filas.forEach((fila, i) => {
    fila.setAttribute('aria-selected', String(i === indice));
    fila.tabIndex = i === indice ? 0 : -1;
  });
  if (enfocar) filas[indice].focus();
  const paquete = estado.paquetes[indice];
  renderAvisos(paquete);
  renderPorQue(paquete);
  construirArbol(paquete);
  construirVolcado(paquete);
}

function alTeclaLista(e) {
  const fila = e.target.closest('tr');
  if (!fila) return;
  const ultimo = estado.paquetes.length - 1;
  const destinos = { ArrowDown: estado.indice + 1, ArrowUp: estado.indice - 1, Home: 0, End: ultimo };
  if (e.key in destinos) {
    e.preventDefault();
    elegirPaquete(Math.max(0, Math.min(ultimo, destinos[e.key])), { enfocar: true });
  } else if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    elegirPaquete(Number(fila.dataset.indice), { enfocar: true });
  }
}

function renderAvisos(paquete) {
  const partes = [];
  if (paquete.corrompida) partes.push(el('p', { clase: 'ws-aviso', texto: AVISO_CORRUPTA }));
  if (paquete.problemas.length) {
    partes.push(el(
      'div', { clase: 'ws-problemas' },
      el('p', { clase: 'ws-problemas-titulo', texto: 'Lo que el disector encontró mal en este paquete:' }),
      el('ul', {}, paquete.problemas.map((texto) => el('li', { texto }))),
    ));
  }
  const contenedor = $('ws-avisos');
  contenedor.replaceChildren(...partes);
  contenedor.hidden = partes.length === 0;
}

/** El texto fijo "¿Por qué 201 y no 205?" con los números de esta captura. */
function renderPorQue(paquete) {
  const sinFcs = estado.incluirFcs ? paquete.longitud - 4 : paquete.longitud;
  $('ws-por-que-titulo').textContent = `¿Por qué ${sinFcs} y no ${sinFcs + 4}?`;
  $('ws-por-que').textContent =
    `El simulador transmite la trama con preámbulo (7 bytes), SFD (1 byte) y FCS (4 bytes). Una captura real no incluye el preámbulo ni el SFD, ` +
    `y normalmente tampoco el FCS: la tarjeta de red ya lo verificó y lo quitó. Por eso Wireshark ve ${sinFcs} bytes en esta trama ` +
    `(${sinFcs + 4} si activas «Incluir FCS en la captura»).`;
}

// ===========================================================================
// Árbol de protocolos (role="tree")
// ===========================================================================
const estaExpandido = (info) => info.li.getAttribute('aria-expanded') === 'true';

function esVisible(info) {
  for (let ancestro = info.padre; ancestro; ancestro = ancestro.padre) {
    if (!estaExpandido(ancestro)) return false;
  }
  return true;
}

function ponerExpandido(info, expandido) {
  if (!info.grupo) return;
  info.li.setAttribute('aria-expanded', String(expandido));
  info.grupo.hidden = !expandido;
  info.toggle.textContent = expandido ? '▾' : '▸';
}

function construirNodo(datos, nivel, padre, expandido) {
  const info = { datos, nivel, padre, id: `ws-n-${estado.nodos.length}`, hijos: [], grupo: null };
  estado.nodos.push(info);
  info.toggle = el('span', { clase: 'ws-toggle', texto: datos.hijos.length ? '▸' : '', attrs: { 'aria-hidden': 'true' } });
  const fila = el('div', { clase: 'ws-nodo' }, info.toggle, el('span', { clase: 'ws-etiqueta', texto: datos.titulo, attrs: { id: `${info.id}-t` } }));
  fila.style.setProperty('--nivel', String(nivel));
  info.li = el('li', {
    dataset: { n: String(estado.nodos.length - 1) },
    attrs: { role: 'treeitem', id: info.id, 'aria-labelledby': `${info.id}-t`, 'aria-level': String(nivel + 1), 'aria-selected': 'false', tabindex: '-1' },
  }, fila);
  if (datos.hijos.length) {
    info.hijos = datos.hijos.map((hijo) => construirNodo(hijo, nivel + 1, info, false));
    info.grupo = el('ul', { attrs: { role: 'group' } }, info.hijos.map((hijo) => hijo.li));
    info.li.append(info.grupo);
    info.li.setAttribute('aria-expanded', 'false');
    info.grupo.hidden = true;
    ponerExpandido(info, expandido);
  }
  return info;
}

function construirArbol(paquete) {
  const previo = estado.seleccionado?.datos.filtro; // para conservar la selección al cambiar de paquete
  estado.nodos = [];
  estado.seleccionado = null;
  // Cada protocolo se ve abierto (sus campos a la vista); "Frame" y los campos con subcampos, cerrados.
  const raices = paquete.arbol.map((datos, i) => construirNodo(datos, 0, null, i > 0));
  $('ws-arbol').replaceChildren(...raices.map((raiz) => raiz.li));
  const elegido = (previo && estado.nodos.find((n) => n.datos.filtro === previo)) || raices[0];
  revelar(elegido);
  seleccionarNodo(elegido);
}

/** Abre los nodos que contienen a `info` para que se vea. */
function revelar(info) {
  for (let ancestro = info.padre; ancestro; ancestro = ancestro.padre) ponerExpandido(ancestro, true);
}

function seleccionarNodo(info, { enfocar = false } = {}) {
  const anterior = estado.seleccionado;
  if (anterior) {
    anterior.li.setAttribute('aria-selected', 'false');
    anterior.li.tabIndex = -1;
  }
  estado.seleccionado = info;
  info.li.setAttribute('aria-selected', 'true');
  info.li.tabIndex = 0;
  if (enfocar) info.li.focus();
  marcarBytes(info.datos.inicio_byte, info.datos.largo_bytes);
  renderEstadoNodo(info);
  asegurarVisible($('ws-arbol'), info.li.firstElementChild);
}

function alTeclaArbol(e) {
  const li = e.target.closest('[role="treeitem"]');
  if (!li || li !== e.target) return;
  const info = estado.nodos[Number(li.dataset.n)];
  const visibles = estado.nodos.filter(esVisible);
  const posicion = visibles.indexOf(info);
  let destino = null;
  switch (e.key) {
    case 'ArrowDown': destino = visibles[posicion + 1]; break;
    case 'ArrowUp': destino = visibles[posicion - 1]; break;
    case 'Home': destino = visibles[0]; break;
    case 'End': destino = visibles[visibles.length - 1]; break;
    case 'ArrowRight':
      if (info.grupo && !estaExpandido(info)) ponerExpandido(info, true);
      else if (info.grupo) destino = info.hijos[0];
      break;
    case 'ArrowLeft':
      if (info.grupo && estaExpandido(info)) ponerExpandido(info, false);
      else destino = info.padre;
      break;
    case 'Enter':
    case ' ':
      if (info.grupo) ponerExpandido(info, !estaExpandido(info));
      break;
    default: return;
  }
  e.preventDefault();
  if (destino) seleccionarNodo(destino, { enfocar: true });
}

function alClicArbol(e) {
  const li = e.target.closest('[role="treeitem"]');
  if (!li) return;
  const info = estado.nodos[Number(li.dataset.n)];
  seleccionarNodo(info, { enfocar: true });
  if (info.grupo && (e.type === 'dblclick' || e.target.closest('.ws-toggle'))) ponerExpandido(info, !estaExpandido(info));
}

function expandirTodo(expandir) {
  estado.nodos.forEach((info) => ponerExpandido(info, expandir));
  if (!expandir) { // al contraer, la selección sube al primer ancestro que sigue a la vista
    let visible = estado.seleccionado;
    while (visible && !esVisible(visible)) visible = visible.padre;
    if (visible) seleccionarNodo(visible);
  }
}

// ===========================================================================
// Barra de estado (como la de Wireshark: nombre del campo y sus bytes)
// ===========================================================================
function nombreDeCampo(info) {
  const titulo = info.datos.titulo;
  const sinPatron = titulo.includes(' = ') ? titulo.split(' = ').slice(1).join(' = ') : titulo; // "0100 .... = Version: 4"
  const corte = info.nivel === 0 ? sinPatron.split(',')[0] : sinPatron.split(':')[0];
  return corte.replace(/^\[|\]$/g, '').trim() || titulo;
}

function describirBytes(datos) {
  const { inicio_byte: inicio, largo_bytes: largo } = datos;
  if (largo === 0) return 'dato calculado por Wireshark, no ocupa bytes de la trama';
  if (largo === 1) return `1 byte (byte ${inicio})`;
  return `${largo} bytes (bytes ${inicio} a ${inicio + largo - 1})`;
}

function renderEstadoNodo(info) {
  const datos = info.datos;
  const lineas = [
    el('p', { clase: 'ws-estado-linea' }, el('strong', { texto: nombreDeCampo(info) }), `${datos.filtro ? ` (${datos.filtro})` : ''}, ${describirBytes(datos)}`),
    datos.bits ? el('p', { texto: `Bits del campo: ${datos.bits} (los puntos son bits de otros campos)` }) : null,
    datos.explicacion ? el('p', { clase: 'ws-estado-explicacion', texto: datos.explicacion }) : null,
  ].filter(Boolean);
  $('ws-estado').replaceChildren(...lineas);
}

// ===========================================================================
// Volcado hexadecimal sincronizado
// ===========================================================================
function construirVolcado(paquete) {
  const bytes = paquete.hex.match(/../g) ?? [];
  estado.bytesHex = [];
  estado.bytesAscii = [];
  estado.marcados = null;
  estado.cursor = 0;
  const filas = [];
  for (let inicio = 0; inicio < bytes.length; inicio += BYTES_POR_FILA) {
    const hex = [];
    const ascii = [];
    bytes.slice(inicio, inicio + BYTES_POR_FILA).forEach((texto, k) => {
      const i = inicio + k;
      const codigo = parseInt(texto, 16);
      estado.bytesHex[i] = el('span', { clase: 'ws-byte', texto, dataset: { i: String(i) } });
      estado.bytesAscii[i] = el('span', { clase: 'ws-byte', texto: codigo >= 0x20 && codigo < 0x7f ? String.fromCharCode(codigo) : '.', dataset: { i: String(i) } });
      hex.push(estado.bytesHex[i], k === 7 ? '  ' : ' ');
      ascii.push(estado.bytesAscii[i]);
    });
    filas.push(el('div', { clase: 'ws-fila-hex' }, el('span', { clase: 'ws-off', texto: inicio.toString(16).padStart(4, '0') }), '  ', el('span', { clase: 'ws-hexes' }, hex), el('span', { clase: 'ws-ascii', attrs: { 'aria-hidden': 'true' } }, ascii)));
  }
  $('ws-hex').replaceChildren(...filas);
  $('ws-hex').scrollTop = 0;
}

function marcarBytes(inicio, largo) {
  const cambiar = (rango, activo) => {
    if (!rango) return;
    for (let i = rango[0]; i < rango[1]; i += 1) {
      estado.bytesHex[i]?.classList.toggle('ws-sel', activo);
      estado.bytesAscii[i]?.classList.toggle('ws-sel', activo);
    }
  };
  cambiar(estado.marcados, false);
  estado.marcados = largo > 0 ? [inicio, inicio + largo] : null;
  cambiar(estado.marcados, true);
  if (estado.marcados) asegurarVisible($('ws-hex'), estado.bytesHex[inicio]);
}

/** Mueve el desplazamiento del contenedor lo justo para ver el elemento (sin mover toda la página). */
function asegurarVisible(contenedor, elemento) {
  if (!elemento) return;
  const arriba = elemento.offsetTop;
  const abajo = arriba + elemento.offsetHeight;
  if (arriba < contenedor.scrollTop) contenedor.scrollTop = Math.max(0, arriba - 4);
  else if (abajo > contenedor.scrollTop + contenedor.clientHeight) contenedor.scrollTop = abajo - contenedor.clientHeight + 4;
}

/** El campo más específico que contiene al byte (los subcampos de bits se resumen en su campo). */
function nodoDelByte(i) {
  let mejor = null;
  for (const info of estado.nodos) {
    const { inicio_byte: inicio, largo_bytes: largo, bits } = info.datos;
    if (largo === 0 || i < inicio || i >= inicio + largo) continue;
    if (info.nivel >= 2 && bits) continue;
    if (!mejor || largo < mejor.datos.largo_bytes) mejor = info;
  }
  return mejor;
}

function moverCursor(i) {
  const total = estado.bytesHex.length;
  if (!total) return;
  estado.bytesHex[estado.cursor]?.classList.remove('ws-cursor');
  estado.cursor = Math.max(0, Math.min(total - 1, i));
  const byte = estado.bytesHex[estado.cursor];
  byte.classList.add('ws-cursor');
  const info = nodoDelByte(estado.cursor);
  if (info) {
    revelar(info);
    seleccionarNodo(info);
  }
  asegurarVisible($('ws-hex'), byte);
  $('ws-anuncio').textContent = `Byte ${estado.cursor}, valor 0x${byte.textContent}${info ? `: ${nombreDeCampo(info)}` : ''}`;
}

function alTeclaVolcado(e) {
  const filaInicio = Math.floor(estado.cursor / BYTES_POR_FILA) * BYTES_POR_FILA;
  const destinos = {
    ArrowRight: estado.cursor + 1, ArrowLeft: estado.cursor - 1,
    ArrowDown: estado.cursor + BYTES_POR_FILA, ArrowUp: estado.cursor - BYTES_POR_FILA,
    Home: filaInicio, End: filaInicio + BYTES_POR_FILA - 1,
  };
  if (!(e.key in destinos)) return;
  e.preventDefault();
  moverCursor(destinos[e.key]);
}

// ===========================================================================
// Conexión de eventos
// ===========================================================================
export function iniciarVistas() {
  iniciarPestanas();
  $('ws-fcs').addEventListener('change', (e) => {
    estado.incluirFcs = e.target.checked;
    if (estado.peticion) cargar();
  });
  $('ws-pcap').addEventListener('click', descargarPcap);
  $('ws-expandir').addEventListener('click', () => expandirTodo(true));
  $('ws-contraer').addEventListener('click', () => expandirTodo(false));

  const cuerpoLista = $('ws-lista-cuerpo');
  cuerpoLista.addEventListener('click', (e) => {
    const fila = e.target.closest('tr');
    if (fila) elegirPaquete(Number(fila.dataset.indice), { enfocar: true });
  });
  cuerpoLista.addEventListener('keydown', alTeclaLista);

  const arbol = $('ws-arbol');
  arbol.addEventListener('click', alClicArbol);
  arbol.addEventListener('dblclick', alClicArbol);
  arbol.addEventListener('keydown', alTeclaArbol);

  const volcado = $('ws-hex');
  volcado.addEventListener('click', (e) => {
    const byte = e.target.closest('.ws-byte');
    if (byte) moverCursor(Number(byte.dataset.i));
  });
  volcado.addEventListener('keydown', alTeclaVolcado);
}
