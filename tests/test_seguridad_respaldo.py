"""
Pruebas automatizadas de seguridad (RNF-04) y conmutacion a respaldo (RNF-05).
Proyecto ACIF104 - Equipo 4.

Levanta instancias efimeras del backend en puertos locales (8011 y 8012) sin
requerir dependencias externas adicionales, y guarda evidencia JSON en:
  outputs/tablas/seguridad_respaldo_api.json
"""

import json
import math
import os
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

RAIZ = Path(__file__).resolve().parent.parent
SALIDA = RAIZ / "outputs" / "tablas" / "seguridad_respaldo_api.json"
CLASES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
TOKEN_PRUEBA = "acif104-token-prueba-segura"

CVE_PRUEBA = {
    "cve_id": "CVE-2026-00010",
    "description": (
        "An authentication bypass vulnerability in the admin panel allows "
        "remote attackers to execute arbitrary commands."
    ),
    "cwe_id": "CWE-287",
    "source_identifier": "cve@mitre.org",
    "reference_count": 4,
    "published_date": "2026-11-01",
}


def esperar_servidor(url_base: str, proceso: subprocess.Popen, timeout: int = 90):
    limite = time.time() + timeout
    while time.time() < limite:
        if proceso.poll() is not None:
            stdout, stderr = proceso.communicate()
            raise RuntimeError(
                f"El servidor temporal termino antes de estar listo.\n"
                f"STDOUT: {stdout}\nSTDERR: {stderr}"
            )
        try:
            with urlopen(f"{url_base}/salud", timeout=3) as resp:
                if resp.status == 200:
                    return json.loads(resp.read())
        except (URLError, HTTPError, TimeoutError):
            time.sleep(0.5)
    raise TimeoutError(f"Tiempo agotado esperando servidor en {url_base}")


def detener_servidor(proceso: subprocess.Popen):
    if proceso is None:
        return
    if proceso.poll() is None:
        proceso.terminate()
        try:
            proceso.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proceso.kill()
            proceso.wait(timeout=5)


def consultar(url_base: str, endpoint: str, datos=None, token=None):
    contenido = json.dumps(datos).encode("utf-8") if datos is not None else None
    cabeceras = {"Content-Type": "application/json"}
    if token is not None:
        cabeceras["X-API-Key"] = token
    req = Request(url_base + endpoint, data=contenido, headers=cabeceras)
    try:
        with urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read())
    except HTTPError as err:
        return err.code, json.loads(err.read())


class TestSeguridadToken(unittest.TestCase):
    """Verifica autenticacion X-API-Key y sanitizacion de entrada (RNF-04)."""

    puerto = 8011
    url = f"http://127.0.0.1:{puerto}"
    proceso = None

    @classmethod
    def setUpClass(cls):
        env = os.environ.copy()
        env["CVE_API_TOKEN"] = TOKEN_PRUEBA
        # Usamos respaldo ligero para agilizar arranque en prueba de autenticacion HTTP
        cmd = [
            sys.executable,
            "-c",
            (
                "import sys, uvicorn; "
                "sys.path.insert(0, '.'); "
                "sys.modules['keras'] = None; "
                "from app.backend.api import app; "
                f"uvicorn.run(app, host='127.0.0.1', port={cls.puerto}, log_level='warning')"
            ),
        ]
        cls.proceso = subprocess.Popen(
            cmd,
            cwd=str(RAIZ),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        esperar_servidor(cls.url, cls.proceso)

    @classmethod
    def tearDownClass(cls):
        detener_servidor(cls.proceso)

    def test_01_salud_publico(self):
        codigo, resp = consultar(self.url, "/salud")
        self.assertEqual(codigo, 200)
        self.assertEqual(resp["estado"], "ok")

    def test_02_predecir_sin_token_retorna_401(self):
        codigo, resp = consultar(self.url, "/predecir", CVE_PRUEBA)
        self.assertEqual(codigo, 401)
        self.assertIn("Token", resp["detail"])

    def test_03_predecir_token_invalido_retorna_401(self):
        codigo, _ = consultar(self.url, "/predecir", CVE_PRUEBA, token="clave-incorrecta")
        self.assertEqual(codigo, 401)

    def test_04_predecir_token_valido_retorna_200(self):
        codigo, resp = consultar(self.url, "/predecir", CVE_PRUEBA, token=TOKEN_PRUEBA)
        self.assertEqual(codigo, 200)
        self.assertIn(resp["severidad_estimada"], CLASES)
        self.assertEqual(len(resp["explicacion_top5"]), 5)

    def test_05_lote_sin_token_retorna_401(self):
        codigo, _ = consultar(self.url, "/predecir_lote", {"cves": [CVE_PRUEBA]})
        self.assertEqual(codigo, 401)

    def test_06_lote_token_valido_retorna_200(self):
        codigo, resp = consultar(
            self.url, "/predecir_lote", {"cves": [CVE_PRUEBA]}, token=TOKEN_PRUEBA
        )
        self.assertEqual(codigo, 200)
        self.assertEqual(resp["n"], 1)

    def test_07_sanitizacion_caracteres_control(self):
        datos = {
            **CVE_PRUEBA,
            "description": "Buffer\x00 overflow\x07 in network\x1b service allows remote code execution.",
        }
        codigo, resp = consultar(self.url, "/predecir", datos, token=TOKEN_PRUEBA)
        self.assertEqual(codigo, 200)
        self.assertIn(resp["severidad_estimada"], CLASES)


class TestRespaldoAutomatico(unittest.TestCase):
    """Verifica conmutacion automatica a Regresion Logistica ante falla del MLP (RNF-05)."""

    puerto = 8012
    url = f"http://127.0.0.1:{puerto}"
    proceso = None

    @classmethod
    def setUpClass(cls):
        env = os.environ.copy()
        env.pop("CVE_API_TOKEN", None)
        # Simula entorno sin Keras/MLP disponible para activar el except de api.py
        cmd = [
            sys.executable,
            "-c",
            (
                "import sys, uvicorn; "
                "sys.path.insert(0, '.'); "
                "sys.modules['keras'] = None; "
                "from app.backend.api import app; "
                f"uvicorn.run(app, host='127.0.0.1', port={cls.puerto}, log_level='warning')"
            ),
        ]
        cls.proceso = subprocess.Popen(
            cmd,
            cwd=str(RAIZ),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        esperar_servidor(cls.url, cls.proceso)

    @classmethod
    def tearDownClass(cls):
        detener_servidor(cls.proceso)

    def test_08_salud_informa_modelo_respaldo(self):
        codigo, resp = consultar(self.url, "/salud")
        self.assertEqual(codigo, 200)
        self.assertTrue(resp["modelo_activo"].startswith("Regresion Logistica (respaldo:"))

    def test_09_prediccion_y_explicacion_lineal_respaldo(self):
        codigo, resp = consultar(self.url, "/predecir", CVE_PRUEBA)
        self.assertEqual(codigo, 200)
        self.assertTrue(resp["modelo"].startswith("Regresion Logistica (respaldo:"))
        self.assertIn(resp["severidad_estimada"], CLASES)
        probs = resp["probabilidades"]
        self.assertAlmostEqual(sum(probs.values()), 1.0, delta=0.001)
        self.assertEqual(len(resp["explicacion_top5"]), 5)
        for item in resp["explicacion_top5"]:
            self.assertTrue(math.isfinite(item["aporte_shap"]))

    def test_10_lote_y_monitoreo_en_respaldo(self):
        codigo, resp = consultar(self.url, "/predecir_lote", {"cves": [CVE_PRUEBA]})
        self.assertEqual(codigo, 200)
        self.assertEqual(resp["n"], 1)

        codigo_m, mon = consultar(self.url, "/monitor")
        self.assertEqual(codigo_m, 200)
        self.assertTrue(mon["modelo_activo"].startswith("Regresion Logistica (respaldo:"))
        self.assertGreaterEqual(mon["total_predicciones"], 1)


if __name__ == "__main__":
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite([
        loader.loadTestsFromTestCase(TestSeguridadToken),
        loader.loadTestsFromTestCase(TestRespaldoAutomatico),
    ])
    runner = unittest.TextTestRunner(verbosity=2)
    resultado = runner.run(suite)

    aprobadas = (
        resultado.testsRun
        - len(resultado.failures)
        - len(resultado.errors)
        - len(resultado.skipped)
    )
    evidencia = {
        "fecha": datetime.now(timezone.utc).isoformat(),
        "requisitos_verificados": ["RNF-04 Seguridad (X-API-Key y sanitizacion)", "RNF-05 Confiabilidad (respaldo Regresion Logistica)"],
        "pruebas_ejecutadas": resultado.testsRun,
        "pruebas_aprobadas": aprobadas,
        "fallos": len(resultado.failures),
        "errores": len(resultado.errors),
        "omitidas": len(resultado.skipped),
        "resultado_exitoso": resultado.wasSuccessful(),
        "detalle_fallos": [{"prueba": str(t), "detalle": d} for t, d in resultado.failures],
        "detalle_errores": [{"prueba": str(t), "detalle": d} for t, d in resultado.errors],
    }

    SALIDA.parent.mkdir(parents=True, exist_ok=True)
    with SALIDA.open("w", encoding="utf-8") as fh:
        json.dump(evidencia, fh, indent=4, ensure_ascii=False)

    print("\nEvidencia guardada en:", SALIDA)
    raise SystemExit(0 if resultado.wasSuccessful() else 1)