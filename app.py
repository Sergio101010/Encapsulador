"""Aplicación Flask: solo recibe la petición, la valida (en servicios/) y responde en JSON.

Ejecutar:  python app.py      (puerto 5000 por defecto; cambia con la variable PORT)
"""
from __future__ import annotations

import os

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from capas.modelos import ErrorValidacion
from servicios import captura as captura_wireshark
from servicios import simulador

MENSAJES_HTTP = {
    404: "Esa ruta no existe.",
    405: "Ese método no está permitido en esta ruta.",
    413: "La petición es demasiado grande.",
}


def _leer_json() -> dict:
    datos = request.get_json(silent=True)
    if not isinstance(datos, dict):
        raise ErrorValidacion(
            "El cuerpo de la petición debe ser un objeto JSON válido (Content-Type: application/json)."
        )
    return datos


def _error_json(mensaje: str, codigo: int):
    return jsonify({"ok": False, "error": mensaje}), codigo


def crear_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 1_000_000  # 1 MB
    app.json.ensure_ascii = False  # el JSON conserva tildes y ñ legibles

    @app.get("/")
    def inicio():
        return render_template("index.html")

    @app.get("/api/protocolos")
    def protocolos():
        return jsonify(simulador.listar_protocolos())

    @app.post("/api/encapsular")
    def encapsular():
        return jsonify(simulador.simular_envio(_leer_json()))

    @app.post("/api/desencapsular")
    def desencapsular():
        return jsonify(simulador.simular_recepcion(_leer_json()))

    @app.post("/api/captura")
    def captura():
        return jsonify(captura_wireshark.capturar(_leer_json()))

    @app.post("/api/captura/pcap")
    def captura_pcap():
        archivo = captura_wireshark.exportar_pcap(_leer_json())
        return Response(
            archivo,
            mimetype="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": 'attachment; filename="captura-simulador.pcap"'},
        )

    # --- Errores: siempre JSON con un mensaje claro, nunca trazas de Python ---
    @app.errorhandler(ErrorValidacion)
    def error_de_validacion(error: ErrorValidacion):
        return _error_json(str(error), 400)

    @app.errorhandler(HTTPException)
    def error_http(error: HTTPException):
        return _error_json(MENSAJES_HTTP.get(error.code, error.description or "Error en la petición."), error.code or 500)

    @app.errorhandler(Exception)
    def error_inesperado(error: Exception):
        app.logger.exception("Error inesperado")  # la traza queda en el log del servidor
        return _error_json("Ocurrió un error interno en el servidor.", 500)

    return app


app = crear_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
