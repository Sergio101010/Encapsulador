/* animacion.js: los PASOS de la simulación y el REPRODUCTOR que los recorre.
 *
 * Idea central: la respuesta de la API se convierte en una lista de pasos (uno por capa del
 * emisor, uno para el medio, uno por capa del receptor y uno final). El reproductor es una
 * pequeña máquina de estados que avanza por esa lista, sola (con requestAnimationFrame) o
 * paso a paso con los botones. La interfaz solo "pinta" el paso actual (ver ui.js).
 */

export const CAPAS = ['aplicacion', 'transporte', 'red', 'enlace', 'fisica'];
export const ORDEN_RECEPTOR = ['fisica', 'enlace', 'red', 'transporte', 'aplicacion'];
export const NOMBRES = {
  aplicacion: 'Aplicación',
  transporte: 'Transporte',
  red: 'Red',
  enlace: 'Enlace',
  fisica: 'Física',
};

// Duración base de cada tipo de paso (ms); se divide por la velocidad elegida.
const DURACION = { capa: 1400, medio: 2800, ruido: 1900, fin: 0 };

// Qué partes de la trama existen en cada momento (alimenta la barra del PDU).
const SIN_PARTES = {
  preambulo: false, cabEnlace: false, colaEnlace: false, relleno: false,
  red: false, transporte: false, cabApp: false, datos: false,
};

// Partes que desaparecen cuando una capa del receptor termina bien.
const QUITA_AL_SUBIR = {
  fisica: ['preambulo'],
  enlace: ['cabEnlace', 'colaEnlace'],
  red: ['red', 'relleno'], // la longitud total de IP permite descartar el relleno de Ethernet
  transporte: ['transporte'],
  aplicacion: ['cabApp'],
};
const PDU_AL_SUBIR = {
  fisica: 'Trama', enlace: 'Paquete', red: 'Segmento', transporte: 'Datos', aplicacion: 'Mensaje',
};

const RESUMEN_RECEPTOR = {
  fisica: 'Se sincroniza con el preámbulo y reconstruye los bytes de la trama.',
  enlace: 'Verifica el FCS, el tipo y la MAC destino, y quita la cabecera y el FCS.',
  red: 'Verifica el checksum y la IP destino, y quita el encabezado y el relleno.',
  transporte: 'Verifica el checksum con la pseudo-cabecera y lee los puertos.',
  aplicacion: 'Interpreta el protocolo y recupera el mensaje.',
};

export const capaDe = (envio, id) => {
  const capa = envio.emisor[id];
  return Array.isArray(capa) ? capa[0] : capa;
};

/** Tamaño en bytes de cada bloque de la barra del PDU (sale de los datos del emisor). */
export function tamanosPdu(envio) {
  return {
    preambulo: 8,
    macDst: 6,
    macOrg: 6,
    tipo: 2,
    ip: capaDe(envio, 'red').bytes_encabezado,
    l4: capaDe(envio, 'transporte').bytes_encabezado,
    app: capaDe(envio, 'aplicacion').bytes_encabezado,
    datos: capaDe(envio, 'aplicacion').bytes_carga,
    relleno: capaDe(envio, 'enlace').bytes_relleno,
    fcs: 4,
  };
}

// ===========================================================================
// Construcción de pasos
// ===========================================================================
/** Pasos del emisor (una capa por paso, de arriba hacia abajo) y el viaje por el medio. */
export function construirPasosEmisor(envio) {
  const p = envio.parametros;
  const app = capaDe(envio, 'aplicacion');
  const tr = capaDe(envio, 'transporte');
  const ip = capaDe(envio, 'red');
  const enl = capaDe(envio, 'enlace');
  const fis = capaDe(envio, 'fisica');
  const mensajeApp = p.protocolo === 'DNS' ? 'consulta DNS' : 'petición HTTP';
  const relleno = enl.bytes_relleno
    ? `, un relleno de ${enl.bytes_relleno} bytes (mínimo de 46 de payload)`
    : '';

  const definiciones = [
    {
      capa: 'aplicacion',
      partes: ['datos', 'cabApp'],
      resumen: `La aplicación convierte el mensaje en una ${mensajeApp}.`,
      texto: `Aplicación: el mensaje (${p.mensaje_bytes} bytes en UTF-8) se codifica como ${mensajeApp} de ${app.bytes_total} bytes.`,
    },
    {
      capa: 'transporte',
      partes: ['transporte'],
      resumen: `Transporte agrega el encabezado ${p.transporte} con los puertos y el checksum.`,
      texto: `Transporte: se agrega el encabezado ${p.transporte} (${tr.bytes_encabezado} bytes) con los puertos ${p.origen.puerto} → ${p.destino.puerto} y un checksum calculado con la pseudo-cabecera.`,
    },
    {
      capa: 'red',
      partes: ['red'],
      resumen: 'Red agrega el encabezado IPv4 con las direcciones IP y el TTL.',
      texto: `Red: se agrega el encabezado IPv4 (${ip.bytes_encabezado} bytes) de ${p.origen.ip} a ${p.destino.ip}, con TTL ${p.ttl} y checksum de cabecera.`,
    },
    {
      capa: 'enlace',
      partes: ['cabEnlace', 'colaEnlace', 'relleno'],
      resumen: 'Enlace agrega las MAC, rellena si hace falta y cierra con el FCS.',
      texto: `Enlace: se agrega la cabecera Ethernet (14 bytes) con las MAC ${p.origen.mac} → ${p.destino.mac}${relleno} y el FCS (4 bytes).`,
    },
    {
      capa: 'fisica',
      partes: ['preambulo'],
      resumen: 'Física antepone el preámbulo y el SFD y convierte la trama en bits.',
      texto: `Física: se anteponen el preámbulo y el SFD (8 bytes) y la trama se convierte en ${enl.bytes_total * 8} bits.`,
    },
  ];

  const pdu = { ...SIN_PARTES };
  const pasos = definiciones.map((d) => {
    d.partes.forEach((parte) => { pdu[parte] = true; });
    const capa = capaDe(envio, d.capa);
    return {
      fase: 'emisor',
      capa: d.capa,
      titulo: `Emisor, capa de ${NOMBRES[d.capa].toLowerCase()}`,
      resumen: d.resumen,
      duracion: DURACION.capa,
      pdu: { ...pdu },
      pduNombre: capa.pdu,
      registro: [{ tipo: 'info', texto: d.texto }],
      seleccion: { lado: 'emisor', capa: d.capa },
    };
  });

  pasos.push({
    fase: 'medio',
    subfase: 'viaje',
    capa: null,
    titulo: 'Medio físico',
    resumen: 'Los bits viajan por el cable, uno detrás de otro.',
    duracion: DURACION.medio,
    pdu: { ...pdu },
    pduNombre: 'Bits',
    registro: [{ tipo: 'info', texto: `Medio: ${fis.bytes_total * 8} bits viajan por el cable (preámbulo, SFD y trama).` }],
    seleccion: { lado: 'emisor', capa: 'fisica' },
  });
  return pasos;
}

/** Pasos del receptor (de abajo hacia arriba) más el paso final con el resultado. */
export function construirPasosRecepcion(envio, recep) {
  const pasos = [];
  let pdu = {
    preambulo: true, cabEnlace: true, colaEnlace: true, relleno: true,
    red: true, transporte: true, cabApp: true, datos: true,
  };
  let pduNombre = 'Bits';

  if (recep.bit_corrompido) {
    const r = recep.bit_corrompido;
    pasos.push({
      fase: 'medio',
      subfase: 'ruido',
      capa: null,
      titulo: 'Medio físico, ruido',
      resumen: `El ruido invierte el bit ${r.posicion} de la trama.`,
      duracion: DURACION.ruido,
      pdu: { ...pdu },
      pduNombre,
      registro: [{
        tipo: 'error',
        texto: `Medio: ruido en la línea. Se invirtió el bit ${r.posicion} de la trama (byte ${r.byte}, campo ${r.campo}).`,
      }],
      seleccion: { lado: 'emisor', capa: 'fisica' },
      ruido: r,
    });
  }

  for (const capa of ORDEN_RECEPTOR) {
    const grupo = recep.pasos.filter((x) => x.capa === capa && !x.accion.startsWith('Ruido'));
    if (!grupo.length) continue;
    const hayError = grupo.some((x) => x.resultado === 'ERROR');
    if (!hayError) {
      const nuevo = { ...pdu };
      QUITA_AL_SUBIR[capa].forEach((parte) => { nuevo[parte] = false; });
      pdu = nuevo;
      pduNombre = PDU_AL_SUBIR[capa];
    }
    pasos.push({
      fase: 'receptor',
      capa,
      resultado: hayError ? 'error' : 'ok',
      titulo: `Receptor, capa de ${NOMBRES[capa].toLowerCase()}`,
      resumen: hayError ? recep.error.mensaje : RESUMEN_RECEPTOR[capa],
      duracion: DURACION.capa,
      pdu: { ...pdu },
      pduNombre,
      registro: grupo.map((x) => ({
        tipo: x.resultado === 'OK' ? 'ok' : 'error',
        texto: `${NOMBRES[capa]} (receptor): ${x.accion}. ${x.detalle}`,
      })),
      seleccion: { lado: 'receptor', capa },
    });
  }

  const final = {
    entregado: recep.entregado,
    mensaje: recep.mensaje_recuperado,
    original: envio.parametros.mensaje,
    error: recep.error,
  };
  pasos.push({
    fase: 'fin',
    capa: null,
    titulo: recep.entregado ? 'Mensaje entregado' : 'Mensaje no entregado',
    resumen: recep.entregado
      ? 'La aplicación del receptor recuperó el mensaje original.'
      : `Se descartó en la capa de ${NOMBRES[recep.error.capa].toLowerCase()}.`,
    duracion: DURACION.fin,
    pdu: recep.entregado ? { ...SIN_PARTES, datos: true } : { ...pdu },
    pduNombre: recep.entregado ? 'Mensaje' : pduNombre,
    registro: [recep.entregado
      ? { tipo: 'ok', texto: `Resultado: mensaje entregado ✔. El receptor recuperó "${recep.mensaje_recuperado}".` }
      : { tipo: 'error', texto: `Resultado: mensaje no entregado ✖. ${recep.error.mensaje}` }],
    seleccion: null,
    final,
  });
  return pasos;
}

/** Estado de cada tarjeta de capa, del medio y del ruido, según el paso actual. */
export function estadoDeCapas(pasos, indice) {
  const emisor = {};
  const receptor = {};
  for (const capa of CAPAS) {
    emisor[capa] = { estado: 'pendiente', actual: false };
    receptor[capa] = { estado: 'espera', actual: false };
  }
  let medio = 'inactivo';
  let ruido = null;
  let recepcionIniciada = false;

  for (let i = 0; i <= indice && i < pasos.length; i++) {
    const paso = pasos[i];
    const actual = i === indice;
    if (paso.fase === 'emisor') {
      emisor[paso.capa] = { estado: 'hecha', actual };
      continue;
    }
    for (const capa of CAPAS) emisor[capa] = { estado: 'hecha', actual: false };
    if (paso.fase === 'medio') {
      if (paso.subfase === 'ruido') {
        medio = 'completo';
        ruido = paso.ruido;
      } else {
        medio = actual ? 'viaje' : 'completo';
      }
      continue;
    }
    medio = 'completo';
    if (!recepcionIniciada) {
      recepcionIniciada = true;
      for (const capa of CAPAS) receptor[capa] = { estado: 'pendiente', actual: false };
    }
    if (paso.fase === 'receptor') {
      receptor[paso.capa] = { estado: paso.resultado, actual };
    } else if (paso.fase === 'fin') {
      for (const capa of CAPAS) {
        if (receptor[capa].estado === 'pendiente') receptor[capa] = { estado: 'noAlcanzada', actual: false };
        receptor[capa].actual = false;
      }
    }
  }
  return { emisor, receptor, medio, ruido };
}

// ===========================================================================
// Reproductor: máquina de estados
// ===========================================================================
/* Estados: 'inactivo' (sin simulación), 'reproduciendo', 'pausado', 'esperando' (se pidió algo
 * al servidor y falta la respuesta), 'terminado' y 'error'.
 *
 * `proveedor(indice, pasos)` se llama cuando se llega al último paso cargado. Devuelve null
 * (no hay más pasos) o una promesa con los pasos nuevos (por ejemplo, los del receptor, que
 * solo existen después de pedirle al servidor que desencapsule la trama).
 */
export class Reproductor {
  constructor({ alPaso, alProgreso, alEstado, alError, proveedor }) {
    Object.assign(this, { alPaso, alProgreso, alEstado, alError, proveedor });
    this.pasos = [];
    this.indice = -1;
    this.estado = 'inactivo';
    this.velocidad = 1;
    this.reducirMovimiento = false;
    this._auto = false;
    this._raf = 0;
    this._ultimo = 0;
    this._transcurrido = 0;
    this._epoca = 0; // sube con cada reinicio: descarta respuestas de simulaciones anteriores
  }

  get paso() {
    return this.pasos[this.indice] ?? null;
  }

  _fijarEstado(estado) {
    if (this.estado === estado) return;
    this.estado = estado;
    this.alEstado?.(estado);
  }

  _duracion(paso) {
    return paso.duracion * (this.reducirMovimiento ? 0.35 : 1);
  }

  _detenerFotograma() {
    cancelAnimationFrame(this._raf);
    this._raf = 0;
  }

  /** Muestra el paso `indice`. Si `completo`, también el final de su animación. */
  _entrar(indice, completo) {
    this.indice = indice;
    const paso = this.pasos[indice];
    this._transcurrido = completo ? this._duracion(paso) : 0;
    this.alPaso?.(paso, indice);
    this.alProgreso?.(paso, completo ? 1 : 0);
  }

  _arrancarFotogramas() {
    this._detenerFotograma();
    this._ultimo = performance.now();
    this._raf = requestAnimationFrame(this._fotograma);
  }

  _fotograma = (ahora) => {
    if (this.estado !== 'reproduciendo') return;
    const delta = Math.min(ahora - this._ultimo, 100); // evita saltos al volver a la pestaña
    this._ultimo = ahora;
    this._transcurrido += delta * this.velocidad;
    const paso = this.paso;
    const duracion = this._duracion(paso);
    this.alProgreso?.(paso, duracion === 0 ? 1 : Math.min(1, this._transcurrido / duracion));
    if (this._transcurrido >= duracion) {
      this._avanzarSolo();
      return;
    }
    this._raf = requestAnimationFrame(this._fotograma);
  };

  async _avanzarSolo() {
    if (this.indice + 1 < this.pasos.length) {
      this._entrar(this.indice + 1, false);
      this._arrancarFotogramas();
      return;
    }
    const ok = await this._extender();
    if (!ok) return;
    // Primero se sale de "esperando" y después se muestra el paso, para que la interfaz no
    // pinte el paso nuevo con el estado viejo.
    this._fijarEstado(this._auto ? 'reproduciendo' : 'pausado');
    this._entrar(this.indice + 1, false);
    if (this._auto) this._arrancarFotogramas();
  }

  /** Pide más pasos al proveedor. Devuelve true si llegaron pasos nuevos. */
  async _extender() {
    const epoca = this._epoca;
    this._detenerFotograma();
    let promesa;
    try {
      promesa = this.proveedor?.(this.indice, this.pasos) ?? null;
    } catch (error) {
      this._fallar(error);
      return false;
    }
    if (!promesa) {
      this._fijarEstado('terminado');
      return false;
    }
    this._fijarEstado('esperando');
    try {
      const nuevos = await promesa;
      if (epoca !== this._epoca) return false;
      if (!nuevos?.length) {
        this._fijarEstado('terminado');
        return false;
      }
      this.pasos.push(...nuevos);
      return true;
    } catch (error) {
      if (epoca === this._epoca) this._fallar(error);
      return false;
    }
  }

  _fallar(error) {
    this._auto = false;
    this._detenerFotograma();
    this._fijarEstado('error');
    this.alError?.(error);
  }

  /** Carga una simulación nueva y muestra su primer paso. */
  cargar(pasos, { reproducir }) {
    this._epoca += 1;
    this._detenerFotograma();
    this.pasos = [...pasos];
    this._auto = reproducir;
    this._entrar(0, !reproducir);
    if (reproducir) {
      this._fijarEstado('reproduciendo');
      this._arrancarFotogramas();
    } else {
      this._fijarEstado('pausado');
    }
  }

  reproducir() {
    if (!this.pasos.length || ['terminado', 'error', 'esperando'].includes(this.estado)) {
      this._auto = this.estado === 'esperando'; // si espera, seguirá sola al llegar
      return;
    }
    this._auto = true;
    this._fijarEstado('reproduciendo');
    this._arrancarFotogramas();
  }

  pausar() {
    this._auto = false;
    if (this.estado === 'reproduciendo') {
      this._detenerFotograma();
      this._fijarEstado('pausado');
    }
  }

  alternar() {
    if (this.estado === 'reproduciendo' || (this.estado === 'esperando' && this._auto)) this.pausar();
    else this.reproducir();
  }

  async siguiente() {
    if (!this.pasos.length || this.estado === 'esperando' || this.estado === 'error') return;
    this.pausar();
    if (this.indice + 1 < this.pasos.length) {
      this._entrar(this.indice + 1, true);
      if (this.estado === 'terminado') this._fijarEstado('pausado');
      return;
    }
    if (this.estado === 'terminado') return;
    const ok = await this._extender();
    if (!ok) return;
    this._fijarEstado('pausado');
    this._entrar(this.indice + 1, true);
  }

  anterior() {
    if (this.indice <= 0 || this.estado === 'esperando' || this.estado === 'error') return;
    this.pausar();
    this._entrar(this.indice - 1, true);
    this._fijarEstado('pausado');
  }

  setVelocidad(velocidad) {
    this.velocidad = velocidad;
  }

  reiniciar() {
    this._epoca += 1;
    this._detenerFotograma();
    this._auto = false;
    this.pasos = [];
    this.indice = -1;
    this._fijarEstado('inactivo');
  }
}
