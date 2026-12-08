"""
Pruebas automatizadas de confiabilidad del backend.
Proyecto ACIF104 - Equipo 4.
Responsable: Alvaro Vergara.
"""

import json
import math
import os
import unittest

from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError


# Configuracion
RAIZ = Path(__file__).resolve().parent.parent

API = os.environ.get(
    "CVE_API_URL",
    "http://127.0.0.1:8000"
)

SALIDA = RAIZ / "outputs/tablas/confiabilidad_api.json"

CLASES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Casos sinteticos para pruebas funcionales
CVE_PRUEBA = {
    "cve_id": "CVE-2026-00001",
    "description": (
        "A vulnerability allows unauthorized access "
        "to sensitive information in a web application."
    ),
    "cwe_id": "CWE-200",
    "source_identifier": "cve@mitre.org",
    "reference_count": 3,
    "published_date": "2026-11-01"
}

CVE_ALTERNATIVO = {
    **CVE_PRUEBA,
    "cve_id": "CVE-2026-00002",
    "description": (
        "A local application displays incorrect "
        "information under specific conditions."
    ),
    "cwe_id": "CWE-20"
}


def consultar(endpoint, datos=None):
    """Realiza solicitudes HTTP al backend."""

    contenido = None

    if datos is not None:
        contenido = json.dumps(datos).encode("utf-8")

    cabeceras = {
        "Content-Type": "application/json"
    }

    token = os.environ.get("CVE_API_TOKEN")

    if token:
        cabeceras["X-API-Key"] = token

    solicitud = Request(
        API + endpoint,
        data=contenido,
        headers=cabeceras
    )

    try:
        with urlopen(solicitud, timeout=120) as respuesta:
            return respuesta.status, json.loads(
                respuesta.read()
            )

    except HTTPError as error:
        return error.code, json.loads(error.read())


class TestBackend(unittest.TestCase):

    def test_01_disponibilidad(self):
        codigo, respuesta = consultar("/salud")

        self.assertEqual(codigo, 200)
        self.assertEqual(respuesta["estado"], "ok")


    def test_02_modelo_activo(self):
        codigo, respuesta = consultar("/salud")

        self.assertEqual(codigo, 200)
        self.assertEqual(
            respuesta["modelo_activo"],
            "MLP refinado"
        )

        self.assertEqual(respuesta["clases"], CLASES)


    def test_03_prediccion_individual(self):
        codigo, respuesta = consultar(
            "/predecir",
            CVE_PRUEBA
        )

        self.assertEqual(codigo, 200)

        severidad = respuesta["severidad_estimada"]

        self.assertIn(severidad, CLASES)

        self.assertEqual(
            respuesta["prioridad_alta"],
            severidad in ["HIGH", "CRITICAL"]
        )


    def test_04_probabilidades(self):
        codigo, respuesta = consultar(
            "/predecir",
            CVE_PRUEBA
        )

        self.assertEqual(codigo, 200)

        probabilidades = respuesta["probabilidades"]

        self.assertEqual(
            set(probabilidades),
            set(CLASES)
        )

        for valor in probabilidades.values():
            self.assertTrue(math.isfinite(valor))
            self.assertGreaterEqual(valor, 0)
            self.assertLessEqual(valor, 1)

        self.assertAlmostEqual(
            sum(probabilidades.values()),
            1.0,
            delta=0.001
        )

        self.assertEqual(
            respuesta["severidad_estimada"],
            max(probabilidades, key=probabilidades.get)
        )


    def test_05_shap_local(self):
        codigo, respuesta = consultar(
            "/predecir",
            CVE_PRUEBA
        )

        self.assertEqual(codigo, 200)

        explicaciones = respuesta["explicacion_top5"]

        self.assertEqual(len(explicaciones), 5)

        for explicacion in explicaciones:
            self.assertIn("variable", explicacion)
            self.assertIn("aporte_shap", explicacion)

            self.assertTrue(
                math.isfinite(explicacion["aporte_shap"])
            )

        codigo, alternativa = consultar(
            "/predecir",
            CVE_ALTERNATIVO
        )

        self.assertEqual(codigo, 200)

        self.assertNotEqual(
            explicaciones,
            alternativa["explicacion_top5"]
        )


    def test_06_categorias_desconocidas(self):
        datos = {
            **CVE_PRUEBA,
            "cwe_id": "CWE-99999",
            "source_identifier": "unknown@example.org"
        }

        codigo, respuesta = consultar(
            "/predecir",
            datos
        )

        self.assertEqual(codigo, 200)

        self.assertIn(
            respuesta["severidad_estimada"],
            CLASES
        )


    def test_07_identificador_invalido(self):
        datos = {
            **CVE_PRUEBA,
            "cve_id": "IDENTIFICADOR-INVALIDO"
        }

        codigo, _ = consultar("/predecir", datos)

        self.assertEqual(codigo, 422)


    def test_08_descripcion_invalida(self):
        datos = {
            **CVE_PRUEBA,
            "description": "Error"
        }

        codigo, _ = consultar("/predecir", datos)

        self.assertEqual(codigo, 422)


    def test_09_referencias_negativas(self):
        datos = {
            **CVE_PRUEBA,
            "reference_count": -5
        }

        codigo, _ = consultar("/predecir", datos)

        self.assertEqual(codigo, 422)


    def test_10_procesamiento_lotes(self):
        datos = {
            "cves": [CVE_PRUEBA, CVE_ALTERNATIVO]
        }

        codigo, respuesta = consultar(
            "/predecir_lote",
            datos
        )

        self.assertEqual(codigo, 200)
        self.assertEqual(respuesta["n"], 2)

        resultados = respuesta["resultados"]

        self.assertEqual(len(resultados), 2)

        identificadores = {
            fila["cve_id"] for fila in resultados
        }

        self.assertEqual(
            identificadores,
            {
                CVE_PRUEBA["cve_id"],
                CVE_ALTERNATIVO["cve_id"]
            }
        )

        riesgos = [
            fila["riesgo_esperado"]
            for fila in resultados
        ]

        self.assertEqual(
            riesgos,
            sorted(riesgos, reverse=True)
        )


    def test_11_lote_vacio(self):
        codigo, _ = consultar(
            "/predecir_lote",
            {"cves": []}
        )

        self.assertEqual(codigo, 422)


    def test_12_limite_lotes(self):
        datos = {
            "cves": [CVE_PRUEBA] * 5001
        }

        codigo, _ = consultar(
            "/predecir_lote",
            datos
        )

        self.assertEqual(codigo, 422)


    def test_13_monitoreo(self):
        codigo, inicial = consultar("/monitor")
        self.assertEqual(codigo, 200)

        codigo, _ = consultar(
            "/predecir",
            CVE_PRUEBA
        )

        self.assertEqual(codigo, 200)

        codigo, respuesta = consultar("/monitor")

        self.assertEqual(codigo, 200)

        self.assertGreater(
            respuesta["total_predicciones"],
            inicial["total_predicciones"]
        )

        self.assertIn("latencia_media_ms", respuesta)
        self.assertIn("latencia_p95_ms", respuesta)
        self.assertIn("psi_clases", respuesta)

        self.assertIn(
            "psi_largo_descripcion",
            respuesta
        )

        self.assertIn("alerta_deriva", respuesta)


if __name__ == "__main__":

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        TestBackend
    )

    ejecutor = unittest.TextTestRunner(verbosity=2)
    resultado = ejecutor.run(suite)

    evidencia = {
        "fecha": datetime.now(timezone.utc).isoformat(),
        "responsable": "Alvaro Vergara",
        "tipo_datos": "Casos sinteticos de prueba funcional",
        "pruebas_ejecutadas": resultado.testsRun,
        "pruebas_aprobadas": (
            resultado.testsRun
            - len(resultado.failures)
            - len(resultado.errors)
            - len(resultado.skipped)
        ),
        "fallos": len(resultado.failures),
        "errores": len(resultado.errors),
        "omitidas": len(resultado.skipped),
        "resultado_exitoso": resultado.wasSuccessful(),
        "detalle_fallos": [
            {"prueba": str(t), "detalle": d}
            for t, d in resultado.failures
        ],
        "detalle_errores": [
            {"prueba": str(t), "detalle": d}
            for t, d in resultado.errors
        ]
    }

    SALIDA.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with SALIDA.open("w", encoding="utf-8") as archivo:
        json.dump(
            evidencia,
            archivo,
            indent=4,
            ensure_ascii=False
        )

    print("\nEvidencia guardada en:", SALIDA)

    raise SystemExit(
        0 if resultado.wasSuccessful() else 1
    )