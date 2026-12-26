"""
Pruebas de rendimiento y escalabilidad del sistema CVE.
Proyecto ACIF104 - Equipo 4.
Responsable: Alvaro Vergara.
"""

import csv
import json
import math
import os
import random
import time
import statistics
import platform
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

# Configuracion
RAIZ = Path(__file__).resolve().parent.parent
API = "http://127.0.0.1:8000"
DATASET = RAIZ / "data/nist_cve_raw.csv"
SALIDA = RAIZ / "outputs/tablas/rendimiento_api.json"
SEMILLA = 42


def consultar(endpoint, datos=None):
    """Ejecuta una solicitud y mide su latencia HTTP."""

    contenido = None

    if datos is not None:
        contenido = json.dumps(datos).encode("utf-8")

    cabeceras = {"Content-Type": "application/json"}
    token = os.environ.get("CVE_API_TOKEN")
    if token:
        cabeceras["X-API-Key"] = token

    solicitud = Request(
        API + endpoint,
        data=contenido,
        headers=cabeceras
    )

    inicio = time.perf_counter()

    with urlopen(solicitud, timeout=120) as respuesta:
        resultado = json.loads(respuesta.read())

    latencia = (time.perf_counter() - inicio) * 1000

    return resultado, latencia


def cargar_cves():
    """Selecciona vulnerabilidades reales sin calificacion."""

    registros = []

    with DATASET.open(encoding="utf-8-sig", newline="") as archivo:

        for fila in csv.DictReader(archivo):

            if fila["base_severity"].strip():
                continue

            if fila["vuln_status"] == "Rejected":
                continue

            descripcion = fila["description"].strip()

            if not 10 <= len(descripcion) <= 4000:
                continue

            registros.append({
                "cve_id": fila["cve_id"],
                "description": descripcion,
                "cwe_id": fila["cwe_id"] or None,
                "source_identifier":
                    fila["source_identifier"] or None,
                "reference_count":
                    int(float(fila["reference_count"] or 0)),
                "published_date":
                    fila["published_date"] or None
            })

    random.Random(SEMILLA).shuffle(registros)

    return registros


def resumir(tiempos):
    """Calcula estadisticas de latencia en milisegundos."""

    ordenados = sorted(tiempos)
    indice = math.ceil(0.95 * len(ordenados)) - 1

    return {
        "promedio_ms": round(statistics.mean(tiempos), 3),
        "mediana_ms": round(statistics.median(tiempos), 3),
        "minimo_ms": round(min(tiempos), 3),
        "maximo_ms": round(max(tiempos), 3),
        "p95_ms": round(ordenados[indice], 3)
    }


def main():

    print("=== PRUEBAS DE RENDIMIENTO ACIF104 ===")

    salud, _ = consultar("/salud")

    if salud["modelo_activo"] != "MLP refinado":
        raise RuntimeError("El modelo MLP no esta activo")

    print("Modelo:", salud["modelo_activo"])

    cves = cargar_cves()

    if len(cves) < 5000:
        raise RuntimeError("Se requieren 5000 CVE validos")

    print("CVE disponibles:", len(cves))

    monitor_inicial, _ = consultar("/monitor")

    resultados = {
        "fecha": datetime.now(timezone.utc).isoformat(),
        "responsable": "Alvaro Vergara",
        "arquitectura_cliente": platform.machine(),
        "modelo": salud["modelo_activo"],
        "semilla": SEMILLA,
        "monitor_inicial": monitor_inicial,
        "prueba_individual": {},
        "pruebas_lotes": []
    }

    # Calentamiento del modelo
    for cve in cves[:3]:
        consultar("/predecir", cve)

    # Prueba individual: 30 consultas con SHAP
    tiempos_http = []
    tiempos_api = []

    for cve in cves[3:33]:

        respuesta, latencia = consultar("/predecir", cve)

        if len(respuesta["explicacion_top5"]) != 5:
            raise RuntimeError("Explicacion SHAP incompleta")

        tiempos_http.append(latencia)
        tiempos_api.append(respuesta["latencia_ms"])

    resultados["prueba_individual"] = {
        "consultas": 30,
        "latencia_http": resumir(tiempos_http),
        "latencia_api": resumir(tiempos_api),
        "cumple_300_ms_todas":
            max(tiempos_api) < 300,
        "mediciones_api_ms": tiempos_api
    }

    print("\nPrediccion individual:")
    print(resultados["prueba_individual"])

    # Pruebas de escalabilidad: tres repeticiones
    for cantidad in [100, 1000, 5000]:

        tiempos_http = []
        tiempos_api = []

        for _ in range(3):

            respuesta, latencia = consultar(
                "/predecir_lote",
                {"cves": cves[:cantidad]}
            )

            if respuesta["n"] != cantidad:
                raise RuntimeError("Lote incompleto")

            tiempos_http.append(latencia)
            tiempos_api.append(
                respuesta["latencia_total_ms"]
            )

        prueba = {
            "cantidad_cve": cantidad,
            "repeticiones": 3,
            "latencia_http": resumir(tiempos_http),
            "latencia_api": resumir(tiempos_api),
            "ms_por_cve": round(
                statistics.mean(tiempos_api) / cantidad,
                4
            ),
            "mediciones_api_ms": tiempos_api
        }

        if cantidad == 5000:
            prueba["cumple_10_segundos_todos"] = (
                max(tiempos_api) < 10000
            )

        resultados["pruebas_lotes"].append(prueba)

        print(f"\nLote de {cantidad} CVE:")
        print(prueba)

    # Recuperar metricas de monitoreo
    monitor, _ = consultar("/monitor")
    resultados["monitor_final"] = monitor

    # Guardar evidencia experimental
    SALIDA.parent.mkdir(parents=True, exist_ok=True)

    with SALIDA.open("w", encoding="utf-8") as archivo:
        json.dump(
            resultados,
            archivo,
            indent=4,
            ensure_ascii=False
        )

    print("\nPruebas finalizadas.")
    print("Resultados guardados en:", SALIDA)


if __name__ == "__main__":
    main()
