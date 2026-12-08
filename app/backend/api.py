"""
api.py - Backend REST (FastAPI) del sistema de priorizacion de CVE.

Endpoints
  GET  /salud           estado del servicio y modelo activo
  POST /predecir        un CVE -> severidad estimada, probabilidades y explicacion SHAP local
  POST /predecir_lote   hasta 5.000 CVE -> predicciones vectorizadas, ordenadas por riesgo
  GET  /monitor         telemetria: latencias, distribucion de predicciones y deriva (PSI)

Requisitos cubiertos: RF-01, RF-02, RNF-02 (explicabilidad), RNF-03 (lotes), RNF-04 (validacion
Pydantic + token opcional), RNF-05 (respaldo con Regresion Logistica) y RNF-06 (monitoreo).
Ejecucion (desde la raiz del repositorio):  uvicorn app.backend.api:app --port 8000
"""
import os
import sys
import json
import time
from collections import deque
from datetime import datetime, timezone
from typing import List, Optional

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(RAIZ, "scripts"))
from comun import preparar_entradas, CLASES, RUTA_MODELOS  # noqa: E402

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
TOKEN = os.environ.get("CVE_API_TOKEN")          # si se define, se exige en la cabecera X-API-Key
app = FastAPI(title="Priorizacion de CVE sin calificar - ACIF104", version="3.0")

# ------------------------------------------------------------------ carga de artefactos
pre = joblib.load(os.path.join(RUTA_MODELOS, "preprocesador.joblib"))
tfidf_mlp = joblib.load(os.path.join(RUTA_MODELOS, "tfidf_mlp.joblib"))
reglog = joblib.load(os.path.join(RUTA_MODELOS, "reglog.joblib"))
referencia = json.load(open(os.path.join(RUTA_MODELOS, "referencia_monitoreo.json")))
nombres_tab = list(pre["tabular"].get_feature_names_out())
nombres_mlp = [f"txt:{t}" for t in tfidf_mlp.get_feature_names_out()] + nombres_tab
nombres_lr = [f"txt:{t}" for t in pre["tfidf"].get_feature_names_out()] + nombres_tab
try:  # modelo principal; si falla (p. ej. sin TensorFlow) se usa el respaldo (RNF-05)
    import keras
    import shap
    mlp = keras.models.load_model(os.path.join(RUTA_MODELOS, "mlp_final.keras"))
    explicador = shap.GradientExplainer(mlp, np.load(os.path.join(RUTA_MODELOS, "fondo_shap.npy")))
    MODELO_ACTIVO = "MLP refinado"
except Exception as e:  # pragma: no cover
    mlp, explicador, MODELO_ACTIVO = None, None, f"Regresion Logistica (respaldo: {e.__class__.__name__})"

registro = deque(maxlen=20000)   # telemetria en memoria (ventana deslizante)


# ------------------------------------------------------------------ esquema de entrada
class CVE(BaseModel):
    """Solo campos disponibles al PUBLICAR un CVE (sin metricas CVSS)."""
    cve_id: Optional[str] = Field(None, max_length=30, pattern=r"^CVE-\d{4}-\d{4,}$")
    description: str = Field(..., min_length=10, max_length=4000)
    cwe_id: Optional[str] = Field(None, max_length=20)
    source_identifier: Optional[str] = Field(None, max_length=120)
    reference_count: int = Field(0, ge=0, le=1000)
    published_date: Optional[str] = None

    @field_validator("description")
    @classmethod
    def limpiar_texto(cls, v):
        # Las descripciones pueden traer fragmentos de exploits: se eliminan caracteres de
        # control y el texto solo se usa como dato (nunca se ejecuta ni se interpola en consultas).
        return "".join(ch for ch in v if ch.isprintable()).strip()


class Lote(BaseModel):
    cves: List[CVE] = Field(..., min_length=1, max_length=5000)


# ------------------------------------------------------------------ utilidades
def verificar_token(x_api_key):
    if TOKEN and x_api_key != TOKEN:
        raise HTTPException(status_code=401, detail="Token invalido o ausente (cabecera X-API-Key)")


def a_dataframe(cves):
    filas = [c.model_dump() for c in cves]
    for f in filas:
        f["published_date"] = f["published_date"] or datetime.now(timezone.utc).isoformat()
    return preparar_entradas(pd.DataFrame(filas))


def predecir_matriz(X):
    if mlp is not None:
        M = np.hstack([tfidf_mlp.transform(X["texto"]).toarray(),
                       pre["tabular"].transform(X).toarray()]).astype("float32")
        return mlp.predict(M, batch_size=1024, verbose=0), M
    S = sp.hstack([pre["tfidf"].transform(X["texto"]), pre["tabular"].transform(X)]).tocsr()
    return reglog.predict_proba(S), S


def explicar(M, clase, k=5):
    """Top-k aportes SHAP a la probabilidad de la clase predicha (positivo = la eleva)."""
    if explicador is not None:
        v = np.array(explicador.shap_values(M, nsamples=60))[0, :, clase]
        nombres = nombres_mlp
    else:  # modelo lineal de respaldo: aporte = coeficiente x valor de la variable
        x = M.toarray()[0]
        v = reglog.coef_[clase] * x
        nombres = nombres_lr
    orden = np.argsort(-np.abs(v))[:k]
    return [{"variable": nombres[i], "aporte_shap": round(float(v[i]), 4)} for i in orden]


def psi(esperado, observado, eps=1e-4):
    """Population Stability Index: > 0,2 indica deriva relevante."""
    e, o = np.clip(np.asarray(esperado), eps, None), np.clip(np.asarray(observado), eps, None)
    return float(np.sum((o - e) * np.log(o / e)))


# ------------------------------------------------------------------ endpoints
@app.get("/salud")
def salud():
    return {"estado": "ok", "modelo_activo": MODELO_ACTIVO, "clases": CLASES}


@app.post("/predecir")
def predecir(cve: CVE, x_api_key: Optional[str] = Header(None)):
    verificar_token(x_api_key)
    t0 = time.time()
    X = a_dataframe([cve])
    p, M = predecir_matriz(X)
    clase = int(p[0].argmax())
    explicacion = explicar(M, clase)
    ms = (time.time() - t0) * 1000
    registro.append({"t": time.time(), "ms": ms, "clase": clase, "largo": float(X["largo_desc"].iloc[0])})
    return {"cve_id": cve.cve_id, "severidad_estimada": CLASES[clase],
            "prioridad_alta": clase >= 2,
            "probabilidades": {c: round(float(v), 4) for c, v in zip(CLASES, p[0])},
            "explicacion_top5": explicacion, "modelo": MODELO_ACTIVO, "latencia_ms": round(ms, 1)}


@app.post("/predecir_lote")
def predecir_lote(lote: Lote, x_api_key: Optional[str] = Header(None)):
    verificar_token(x_api_key)
    t0 = time.time()
    X = a_dataframe(lote.cves)
    p, _ = predecir_matriz(X)
    clases = p.argmax(1)
    # puntaje de riesgo esperado (0-3) para ordenar la cola de parches del SOC
    riesgo = p @ np.arange(4)
    ms = (time.time() - t0) * 1000
    for c, l in zip(clases, X["largo_desc"]):
        registro.append({"t": time.time(), "ms": ms / len(clases), "clase": int(c), "largo": float(l)})
    salida = [{"cve_id": c.cve_id, "severidad_estimada": CLASES[k], "prob_critical": round(float(pp[3]), 4),
               "riesgo_esperado": round(float(r), 3)} for c, k, pp, r in zip(lote.cves, clases, p, riesgo)]
    salida.sort(key=lambda d: -d["riesgo_esperado"])
    return {"n": len(salida), "latencia_total_ms": round(ms, 1), "resultados": salida}


@app.get("/monitor")
def monitor():
    if not registro:
        return {"total_predicciones": 0, "modelo_activo": MODELO_ACTIVO}
    r = pd.DataFrame(registro)
    dist = np.bincount(r["clase"], minlength=4) / len(r)
    frec_largo = np.histogram(r["largo"], bins=referencia["largo_bins"])[0]
    frec_largo = frec_largo / max(frec_largo.sum(), 1)
    psi_clases, psi_largo = psi(referencia["clases_predichas"], dist), psi(referencia["largo_frec"], frec_largo)
    return {"modelo_activo": MODELO_ACTIVO, "total_predicciones": len(r),
            "latencia_media_ms": round(r["ms"].mean(), 2), "latencia_p95_ms": round(r["ms"].quantile(0.95), 2),
            "distribucion_predicha": {c: round(float(v), 4) for c, v in zip(CLASES, dist)},
            "distribucion_referencia": dict(zip(CLASES, referencia["clases_predichas"])),
            "psi_clases": round(psi_clases, 4), "psi_largo_descripcion": round(psi_largo, 4),
            "alerta_deriva": bool(max(psi_clases, psi_largo) > 0.2) if len(r) >= 200 else None}
