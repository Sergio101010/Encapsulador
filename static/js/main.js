/* main.js: une todo. Escucha los botones, llama a la API y le dice a la interfaz qué pintar.
 *
 * Flujo de una simulación:
 *   Enviar → POST /api/encapsular → pasos del emisor y del medio → el reproductor los recorre
 *   → al terminar el medio pide POST /api/desencapsular → pasos del receptor → resultado.
 */
import * as api from './api.js';
import {
  CAPAS, NOMBRES, Reproductor, capaDe, construirPasosEmisor, construirPasosRecepcion,
  estadoDeCapas, tamanosPdu,
} from './animacion.js';
import * as ui from './ui.js';
import * as wireshark from './wireshark.js';

const PROTOCOLOS_RESPALDO = [
  { protocolo: 'HTTP', transporte: 'TCP', puerto_origen: 50432, puerto_destino: 80, etiqueta_mensaje: 'Cuerpo del mensaje', ejemplo: 'Hola, ¿cómo estás?' },
  { protocolo: 'DNS', transporte: 'UDP', puerto_origen: 50432, puerto_destino: 53, etiqueta_mensaje: 'Nombre de dominio', ejemplo: 'www.example.com' },
];

const LECTURA_INICIAL = 'Escribe un mensaje, ajusta lo que quieras y pulsa Enviar.';
const $ = (id) => document.getElementById(id);

// Datos de la simulación en curso.
const sim = {
  ejecucion: 0, // sube con cada Enviar: descarta respuestas viejas
  cargando: false,
  envio: null, // respuesta de /api/encapsular
  recep: null, // respuesta de /api/desencapsular
  config: null, // lo que se envió al servidor
  receptor: null, // IP y MAC del receptor real
  tam: null, // bytes de cada bloque de la barra
  seleccion: null, // capa elegida para el detalle
  vista: null, // estado de las tarjetas en el paso actual
  recepcionSolicitada: false,
};

// ===========================================================================
// Reproductor
// ===========================================================================
const reproductor = new Reproductor({
  alPaso: pintarPaso,
  alProgreso(paso, fraccion) {
    if (paso.fase === 'medio' && paso.subfase === 'viaje') {
      ui.renderMedio(fraccion >= 1 ? 'completo' : 'viaje', fraccion, null);
    }
  },
  alEstado(estado) {
    pintarControles();
    if (estado === 'esperando') ui.mostrarLectura('Enviando la trama al receptor...');
  },
  alError(error) {
    ui.mostrarAlerta(error.message);
    ui.mostrarLectura('La simulación se detuvo por un error. Pulsa Reiniciar y vuelve a enviar.');
  },
  proveedor() {
    // Al llegar al último paso cargado (el medio) falta el receptor: se le pide al servidor.
    if (sim.recepcionSolicitada || !sim.envio) return null;
    sim.recepcionSolicitada = true;
    return solicitarRecepcion();
  },
});

const mediaMovimiento = window.matchMedia('(prefers-reduced-motion: reduce)');
reproductor.reducirMovimiento = mediaMovimiento.matches;
mediaMovimiento.addEventListener('change', (e) => { reproductor.reducirMovimiento = e.matches; });

function pintarControles() {
  ui.renderControles({
    estado: reproductor.estado,
    indice: reproductor.indice,
    total: reproductor.pasos.length,
    hayDatos: Boolean(sim.envio),
  });
}

function pintarPaso(paso, indice) {
  const pasos = reproductor.pasos;
  sim.vista = estadoDeCapas(pasos, indice);
  if (paso.seleccion) sim.seleccion = paso.seleccion;
  ui.renderPilas(sim.vista, sim.envio, sim.recep, sim.seleccion);
  ui.renderMedio(sim.vista.medio, sim.vista.medio === 'completo' ? 1 : 0, sim.vista.ruido);
  ui.renderDiagrama(paso.pdu, sim.tam, paso.pduNombre);
  ui.renderDetalle(sim.seleccion, sim.envio, sim.recep);
  ui.sincronizarRegistro(pasos.slice(0, indice + 1).flatMap((p) => p.registro));
  ui.renderResultado(paso.final ?? null);
  const total = sim.recep ? ` de ${pasos.length}` : '';
  ui.mostrarLectura(`Paso ${indice + 1}${total}: ${paso.titulo}. ${paso.resumen}`);
  pintarControles();
}

// ===========================================================================
// Llamadas al servidor
// ===========================================================================
function totalBitsTrama() {
  return (sim.envio.tramas_hex[0].length / 2) * 8;
}

/** Comprueba que la posición elegida cabe en la trama. Devuelve el texto del error o null. */
function errorDePosicion(corrupcion) {
  if (!corrupcion.activar || corrupcion.modo !== 'posicion') return null;
  const total = totalBitsTrama();
  const bit = corrupcion.posicion;
  if (Number.isInteger(bit) && bit >= 0 && bit < total) return null;
  return `La posición del bit debe estar entre 0 y ${total - 1} (la trama mide ${total} bits).`;
}

async function solicitarRecepcion() {
  const corrupcion = ui.leerCorrupcion();
  const problema = errorDePosicion(corrupcion);
  if (problema) {
    ui.mostrarError('bit-posicion', problema);
    throw new api.ErrorApi(problema);
  }
  const cuerpo = { tramas_hex: sim.envio.tramas_hex, receptor: sim.receptor };
  if (corrupcion.activar) {
    cuerpo.corrupcion = { activar: true, trama: 0, bit: corrupcion.modo === 'posicion' ? corrupcion.posicion : null };
  }
  const ejecucion = sim.ejecucion;
  const recep = await api.desencapsular(cuerpo);
  if (ejecucion !== sim.ejecucion) return [];
  sim.recep = recep;
  // La trama ya pasó por el medio: el modo Wireshark puede mostrar lo que "vio" la captura.
  wireshark.prepararCaptura({
    tramas_hex: sim.envio.tramas_hex,
    bit_corrompido: recep.bit_corrompido?.posicion ?? null,
    trama_corrompida: recep.bit_corrompido?.trama ?? 0,
  });
  return construirPasosRecepcion(sim.envio, recep);
}

// ===========================================================================
// Acciones de los botones
// ===========================================================================
function limpiarSimulacion() {
  Object.assign(sim, { envio: null, recep: null, config: null, receptor: null, tam: null, seleccion: null, vista: null, recepcionSolicitada: false });
  const inicial = estadoDeCapas([], -1);
  sim.vista = inicial;
  ui.renderPilas(inicial, null, null, null);
  ui.prepararMedio(null);
  ui.renderMedio('inactivo', 0, null);
  ui.renderDiagrama(null, null, '');
  ui.renderDetalle(null, null, null);
  ui.vaciarRegistro();
  ui.renderResultado(null);
  ui.configurarMaxBit(0);
  wireshark.limpiarCaptura();
  ui.mostrarLectura(LECTURA_INICIAL);
  pintarControles();
}

async function iniciar(automatico) {
  if (sim.cargando) return;
  ui.ocultarAlerta();
  const formulario = ui.validarFormulario();
  if (!formulario.valido) {
    ui.mostrarAlerta('Hay datos del formulario que corregir antes de enviar.');
    return;
  }
  reproductor.reiniciar();
  limpiarSimulacion();
  const ejecucion = ++sim.ejecucion;
  sim.cargando = true;
  ui.marcarCargando(true);
  ui.mostrarLectura('Encapsulando el mensaje en el servidor...');
  let envio;
  try {
    envio = await api.encapsular(formulario.cuerpo);
  } catch (error) {
    if (ejecucion === sim.ejecucion) {
      ui.mostrarAlerta(error.message);
      ui.mostrarLectura(LECTURA_INICIAL);
    }
    return;
  } finally {
    if (ejecucion === sim.ejecucion) {
      sim.cargando = false;
      ui.marcarCargando(false);
    }
  }
  if (ejecucion !== sim.ejecucion) return;

  Object.assign(sim, { envio, config: formulario.cuerpo, receptor: formulario.receptor, tam: tamanosPdu(envio) });
  ui.configurarMaxBit(totalBitsTrama());
  const problema = errorDePosicion(ui.leerCorrupcion());
  if (problema) { // la posición solo se puede comprobar ahora que se conoce el tamaño de la trama
    ui.mostrarError('bit-posicion', problema);
    ui.mostrarAlerta(problema);
    ui.mostrarLectura('Corrige la posición del bit y vuelve a enviar.');
    return;
  }
  ui.prepararMedio(envio);
  reproductor.cargar(construirPasosEmisor(envio), { reproducir: automatico });
  const escenario = $('escenario');
  if (escenario.getBoundingClientRect().top > window.innerHeight * 0.6) {
    escenario.scrollIntoView({ block: 'start', behavior: mediaMovimiento.matches ? 'auto' : 'smooth' });
  }
}

async function siguiente() {
  if (sim.cargando) return;
  if (reproductor.estado === 'inactivo') await iniciar(false);
  else await reproductor.siguiente();
}

function reiniciar() {
  sim.ejecucion += 1; // ignora cualquier respuesta que todavía no llegó
  sim.cargando = false;
  ui.marcarCargando(false);
  reproductor.reiniciar();
  ui.ocultarAlerta();
  limpiarSimulacion();
}

function seleccionarCapa(lado, capa) {
  sim.seleccion = { lado, capa };
  ui.renderPilas(sim.vista ?? estadoDeCapas([], -1), sim.envio, sim.recep, sim.seleccion);
  ui.renderDetalle(sim.seleccion, sim.envio, sim.recep);
}

// ===========================================================================
// Exportar (JSON y texto), generados en el navegador con Blob
// ===========================================================================
function marcaDeTiempo() {
  const f = new Date();
  const dos = (n) => String(n).padStart(2, '0');
  return `${f.getFullYear()}${dos(f.getMonth() + 1)}${dos(f.getDate())}-${dos(f.getHours())}${dos(f.getMinutes())}${dos(f.getSeconds())}`;
}

function reporteTexto() {
  const p = sim.envio.parametros;
  const l = [];
  l.push('SIMULADOR DE ENCAPSULACIÓN OSI / TCP-IP', `Generado: ${new Date().toLocaleString('es-CO')}`, '');
  l.push('PARÁMETROS');
  l.push(`  Protocolo: ${p.protocolo} (sobre ${p.transporte})`);
  l.push(`  Mensaje: ${p.mensaje} (${p.mensaje_bytes} bytes en UTF-8)`);
  l.push(`  Origen: ${p.origen.ip}:${p.origen.puerto}, MAC ${p.origen.mac}`);
  l.push(`  Destino: ${p.destino.ip}:${p.destino.puerto}, MAC ${p.destino.mac}`);
  l.push(`  Receptor real: ${sim.receptor.ip}, MAC ${sim.receptor.mac}`);
  l.push(`  MTU: ${p.mtu} bytes, TTL: ${p.ttl}`, '');
  l.push('EMISOR (de arriba hacia abajo)');
  for (const id of CAPAS) {
    const c = capaDe(sim.envio, id);
    l.push(`  ${NOMBRES[id]}: ${c.pdu} de ${c.bytes_total} bytes (encabezado ${c.bytes_encabezado}, carga ${c.bytes_carga}, cola ${c.bytes_cola}, relleno ${c.bytes_relleno})`);
    for (const campo of c.campos) l.push(`    - ${campo.nombre}: ${campo.valor} [${campo.tamano_bits} bits]`);
  }
  l.push('', 'TRAMA ETHERNET (hexadecimal, sin preámbulo)', `  ${capaDe(sim.envio, 'enlace').hex}`, '');
  if (!sim.recep) {
    l.push('RECEPTOR', '  La recepción todavía no se simuló.');
    return l.join('\n');
  }
  l.push('MEDIO');
  if (sim.recep.bit_corrompido) {
    const r = sim.recep.bit_corrompido;
    l.push(`  Ruido: se invirtió el bit ${r.posicion} de la trama (byte ${r.byte}, campo ${r.campo}).`);
  } else {
    l.push('  Sin ruido: la trama llegó intacta.');
  }
  l.push('', 'RECEPTOR (de abajo hacia arriba)');
  for (const paso of sim.recep.pasos) {
    l.push(`  [${paso.resultado}] ${NOMBRES[paso.capa]}: ${paso.accion}. ${paso.detalle}`);
  }
  l.push('', 'RESULTADO');
  if (sim.recep.entregado) {
    l.push(`  Mensaje entregado: ${sim.recep.mensaje_recuperado}`);
    l.push(`  Coincide con el original: ${sim.recep.mensaje_recuperado === p.mensaje ? 'sí' : 'no'}`);
  } else {
    l.push(`  Mensaje no entregado. Capa: ${NOMBRES[sim.recep.error.capa]}. Código: ${sim.recep.error.codigo}.`);
    l.push(`  ${sim.recep.error.mensaje}`);
  }
  return l.join('\n');
}

function exportarJson() {
  const datos = {
    simulador: 'Simulador de encapsulación OSI / TCP-IP',
    generado: new Date().toISOString(),
    configuracion: sim.config,
    receptor: sim.receptor,
    emision: sim.envio,
    recepcion: sim.recep,
  };
  ui.descargar(`simulacion-${marcaDeTiempo()}.json`, JSON.stringify(datos, null, 2), 'application/json');
}

function exportarTexto() {
  ui.descargar(`simulacion-${marcaDeTiempo()}.txt`, reporteTexto(), 'text/plain;charset=utf-8');
}

// ===========================================================================
// Eventos
// ===========================================================================
function conectarEventos() {
  $('formulario').addEventListener('submit', (e) => { e.preventDefault(); iniciar(true); });
  $('btn-enviar').addEventListener('click', () => iniciar(true));
  $('btn-anterior').addEventListener('click', () => reproductor.anterior());
  $('btn-siguiente').addEventListener('click', siguiente);
  $('btn-pausa').addEventListener('click', () => reproductor.alternar());
  $('btn-reiniciar').addEventListener('click', reiniciar);
  $('btn-restablecer').addEventListener('click', () => { ui.restablecerFormulario(); ui.ocultarAlerta(); });
  $('velocidad').addEventListener('change', (e) => reproductor.setVelocidad(Number(e.target.value)));
  $('btn-json').addEventListener('click', exportarJson);
  $('btn-txt').addEventListener('click', exportarTexto);

  const alCambiarCorrupcion = () => {
    ui.sincronizarOpcionesBit();
    if (sim.recepcionSolicitada) ui.mostrarLectura('El cambio de ruido se aplicará en el próximo envío.');
  };
  $('corromper').addEventListener('change', alCambiarCorrupcion);
  document.querySelectorAll('input[name="modo-bit"]').forEach((r) => r.addEventListener('change', alCambiarCorrupcion));

  // Atajos: espacio = pausar o reanudar, flechas = paso anterior o siguiente.
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.target.matches('input, textarea, select, summary')) return;
    if (e.target.closest('#vista-wireshark, [role="tablist"]')) return; // ahí las flechas y el espacio son de la vista
    if (e.key === ' ') { e.preventDefault(); reproductor.alternar(); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); siguiente(); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); reproductor.anterior(); }
  });
  // En un botón enfocado, la barra espaciadora también dispararía su clic al soltarla.
  document.addEventListener('keyup', (e) => {
    if (e.key === ' ' && e.target.matches('button')) e.preventDefault();
  });
}

async function iniciarApp() {
  ui.construirEscenario(seleccionarCapa);
  ui.construirDiagrama();
  let protocolos;
  try {
    protocolos = (await api.obtenerProtocolos()).protocolos;
  } catch (error) {
    ui.mostrarAlerta(`${error.message} Se usan los protocolos por defecto.`);
    protocolos = PROTOCOLOS_RESPALDO;
  }
  ui.iniciarFormulario(protocolos);
  ui.sincronizarOpcionesBit();
  wireshark.iniciarVistas();
  conectarEventos();
  limpiarSimulacion();
}

iniciarApp();
