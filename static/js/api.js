/* api.js: comunicación con el backend Flask (solo fetch, nada de interfaz). */

/** Error de la API con el mensaje en español que se le muestra al usuario. */
export class ErrorApi extends Error {
  constructor(mensaje, estado = 0) {
    super(mensaje);
    this.name = 'ErrorApi';
    this.estado = estado;
  }
}

async function pedir(url, opciones) {
  let respuesta;
  try {
    respuesta = await fetch(url, opciones);
  } catch {
    throw new ErrorApi('No se pudo conectar con el servidor. Comprueba que "python app.py" siga ejecutándose.');
  }
  let datos = null;
  try {
    datos = await respuesta.json();
  } catch {
    /* la respuesta no era JSON: se maneja abajo */
  }
  if (!respuesta.ok || !datos || datos.ok === false) {
    throw new ErrorApi(datos?.error ?? `El servidor respondió con el estado ${respuesta.status}.`, respuesta.status);
  }
  return datos;
}

function enviarJson(url, cuerpo) {
  return pedir(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(cuerpo),
  });
}

export const obtenerProtocolos = () => pedir('/api/protocolos');
export const encapsular = (cuerpo) => enviarJson('/api/encapsular', cuerpo);
export const desencapsular = (cuerpo) => enviarJson('/api/desencapsular', cuerpo);
export const capturar = (cuerpo) => enviarJson('/api/captura', cuerpo);

/** Pide el archivo .pcap y devuelve su contenido (un Blob). */
export async function descargarPcap(cuerpo) {
  let respuesta;
  try {
    respuesta = await fetch('/api/captura/pcap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cuerpo),
    });
  } catch {
    throw new ErrorApi('No se pudo conectar con el servidor. Comprueba que "python app.py" siga ejecutándose.');
  }
  if (!respuesta.ok) {
    const datos = await respuesta.json().catch(() => null);
    throw new ErrorApi(datos?.error ?? `El servidor respondió con el estado ${respuesta.status}.`, respuesta.status);
  }
  return respuesta.blob();
}
