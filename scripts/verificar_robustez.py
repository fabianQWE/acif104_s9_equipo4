"""
Verificaciones de robustez del modelo desplegado (Fase 4). No reentrena ni modifica modelos.
Proyecto ACIF104 - Equipo 4.

  1. Mes no visto: cambia la fecha de los CVE de prueba a diciembre y mide el efecto.
  2. Limpieza de texto de la API: cuenta las predicciones que cambian porque limpiar_texto
     elimina los saltos de linea sin reemplazarlos por un espacio.
  3. Enmascarado CVSS: cuenta los textos donde queda parte del puntaje.

Salida: outputs/tablas/verificacion_robustez.json
Ejecucion: python scripts/verificar_robustez.py
"""
import json
import os

import joblib
import keras
import numpy as np
from sklearn.metrics import f1_score, recall_score

from ablacion_atajos import contiene_cvss, enmascarar_cvss
from comun import (CLASES, RUTA_MODELOS, RUTA_TAB, cargar_datos, conjunto_inferencia,
                   particionar, preparar_entradas)

pre = joblib.load(os.path.join(RUTA_MODELOS, "preprocesador.joblib"))
tfidf = joblib.load(os.path.join(RUTA_MODELOS, "tfidf_mlp.joblib"))
mlp = keras.models.load_model(os.path.join(RUTA_MODELOS, "mlp_final.keras"))


def predecir(df):
    X = preparar_entradas(df)
    M = np.hstack([tfidf.transform(X["texto"]).toarray(),
                   pre["tabular"].transform(X).toarray()]).astype("float32")
    return mlp.predict(M, batch_size=1024, verbose=0).argmax(1)


def limpiar_como_api(texto):
    """Misma operacion que CVE.limpiar_texto en app/backend/api.py."""
    return "".join(ch for ch in texto if ch.isprintable()).strip()


def metricas(y, pred):
    return {"f1_macro": round(float(f1_score(y, pred, average="macro")), 4),
            "recall_critical": round(float(recall_score(y == 3, pred == 3)), 4)}


def conteo(pred):
    return dict(zip(CLASES, np.bincount(pred, minlength=4).tolist()))


df = cargar_datos()
etiquetados, y, _, _, i_te = particionar(df)
prueba, yte = etiquetados.loc[i_te], y.loc[i_te].values
p_base = predecir(prueba)
p_dic = predecir(prueba.assign(published_date="2026-12-26T00:00:00"))

inf = conjunto_inferencia(df)
p_crudo = predecir(inf)
p_api = predecir(inf.assign(description=inf["description"].map(limpiar_como_api)))

con_cvss = etiquetados.loc[etiquetados["description"].map(contiene_cvss), "description"]
resto = con_cvss.map(enmascarar_cvss).str.contains(
    r"\d\s*\((?:Confidentiality|Integrity|Availability)", regex=True)

salida = {
    "mes_no_visto": {"registros": len(prueba), "fecha_original": metricas(yte, p_base),
                     "fecha_diciembre": metricas(yte, p_dic),
                     "predicciones_que_cambian_pct": round(float((p_base != p_dic).mean() * 100), 1)},
    "limpieza_texto_api": {"registros": len(inf), "predicciones_que_cambian": int((p_crudo != p_api).sum()),
                           "sin_limpieza": conteo(p_crudo), "con_limpieza_api": conteo(p_api)},
    "enmascarado_cvss": {"textos_con_cvss": len(con_cvss), "con_resto_de_puntaje": int(resto.sum())},
}
with open(os.path.join(RUTA_TAB, "verificacion_robustez.json"), "w", encoding="utf-8") as fh:
    json.dump(salida, fh, indent=2, ensure_ascii=False)
print(json.dumps(salida, indent=2, ensure_ascii=False))
