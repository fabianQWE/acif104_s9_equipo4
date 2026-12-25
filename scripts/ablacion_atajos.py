"""
Ablacion de posibles atajos no causales sobre particion temporal (Fase 4).
Proyecto ACIF104 - Equipo 4.

Evalua el impacto cuantitativo de:
  1. Eliminar variables de calendario (mes, dia_sem) derivadas de published_date.
  2. Enmascarar menciones explicitas de puntajes/vectores CVSS presentes en description.
  3. Aplicar ambas medidas de forma conjunta.

Particion cronologica identica a scripts/validacion_temporal.py:
  - Entrenamiento: enero a julio de 2026
  - Validacion:    agosto de 2026
  - Prueba:        septiembre a noviembre de 2026
"""

import gc
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import scipy.sparse as sp
import keras
from keras import layers
from sklearn.compose import ColumnTransformer
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "scripts"))

from comun import (  # noqa: E402
    CLASES,
    MAPA_OBJETIVO,
    SEMILLA,
    construir_tfidf,
    preparar_entradas,
)

DATASET = RAIZ / "data" / "nist_cve_raw.csv"
SALIDA_TAB = RAIZ / "outputs" / "tablas"
SALIDA_FIG = RAIZ / "outputs" / "figuras"
SALIDA_TAB.mkdir(parents=True, exist_ok=True)
SALIDA_FIG.mkdir(parents=True, exist_ok=True)

# Patrones para detectar y enmascarar menciones explicitas de CVSS en descripciones (p. ej. Oracle)
PATRONES_CVSS = [
    re.compile(r"\(?\bCVSS:\d\.\d/[A-Za-z0-9:/._-]+\)?", re.IGNORECASE),
    re.compile(
        r"\bCVSS(?:\s*v?\d(?:\.\d)?)?\s+(?:Base\s+|Temporal\s+|Environmental\s+)?"
        r"(?:Score|Vector|rating)\b[^.\n]*\.?",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:Base\s+Score|CVSS\s+Score)\s*(?:of|:)?\s*\d+(?:\.\d+)?\b", re.IGNORECASE),
]


def contiene_cvss(texto: str) -> bool:
    return any(p.search(texto) for p in PATRONES_CVSS)


def enmascarar_cvss(texto: str) -> str:
    limpio = texto
    for patron in PATRONES_CVSS:
        limpio = patron.sub(" ", limpio)
    return re.sub(r"\s+", " ", limpio).strip()


def construir_tabular_ablacion(incluir_calendario: bool, top_cwe: int = 40, top_fuente: int = 30):
    cols_num = ["log_refs", "largo_desc", "mes", "dia_sem"] if incluir_calendario else ["log_refs", "largo_desc"]
    return ColumnTransformer([
        ("cwe", OneHotEncoder(max_categories=top_cwe, handle_unknown="infrequent_if_exist"), ["cwe"]),
        ("fuente", OneHotEncoder(max_categories=top_fuente, handle_unknown="infrequent_if_exist"), ["fuente"]),
        ("num", StandardScaler(), cols_num),
    ])


def evaluar(y_real, probabilidades):
    pred = probabilidades.argmax(axis=1)
    errores_no_ady = float(np.mean(np.abs(y_real - pred) >= 2) * 100.0)
    crit_mask = y_real == 3
    crit_en_alta = float(np.mean(pred[crit_mask] >= 2)) if crit_mask.any() else 0.0
    return {
        "accuracy": float(accuracy_score(y_real, pred)),
        "precision_macro": float(precision_score(y_real, pred, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y_real, pred, average="macro", zero_division=0)),
        "f1_macro": float(f1_score(y_real, pred, average="macro", zero_division=0)),
        "auc_ovr_macro": float(roc_auc_score(y_real, probabilidades, multi_class="ovr", average="macro")),
        "recall_low": float(recall_score(y_real, pred, labels=[0], average="macro", zero_division=0)),
        "recall_critical": float(recall_score(y_real, pred, labels=[3], average="macro", zero_division=0)),
        "f1_prioridad_alta": float(f1_score(y_real >= 2, pred >= 2, zero_division=0)),
        "critical_en_prioridad_alta": crit_en_alta,
        "errores_no_adyacentes_pct": round(errores_no_ady, 3),
    }


def ejecutar_escenario(nombre, descripcion, train_df, val_df, test_df, incluir_calendario, enmascarar_texto):
    print(f"\n--- Ejecutando escenario: {nombre} ---")
    keras.backend.clear_session()
    keras.utils.set_random_seed(SEMILLA)

    tr_df = train_df.copy()
    va_df = val_df.copy()
    te_df = test_df.copy()

    if enmascarar_texto:
        tr_df["description"] = tr_df["description"].fillna("").astype(str).map(enmascarar_cvss)
        va_df["description"] = va_df["description"].fillna("").astype(str).map(enmascarar_cvss)
        te_df["description"] = te_df["description"].fillna("").astype(str).map(enmascarar_cvss)

    Xtr = preparar_entradas(tr_df)
    Xva = preparar_entradas(va_df)
    Xte = preparar_entradas(te_df)

    ytr = tr_df["objetivo"].to_numpy()
    yva = va_df["objetivo"].to_numpy()
    yte = te_df["objetivo"].to_numpy()

    tfidf = construir_tfidf(5000)
    tfidf.set_params(dtype=np.float32)
    tabular = construir_tabular_ablacion(incluir_calendario=incluir_calendario)

    tfidf.fit(Xtr["texto"])
    tabular.fit(Xtr)

    def transformar(datos):
        texto = tfidf.transform(datos["texto"])
        tabla = sp.csr_matrix(tabular.transform(datos), dtype=np.float32)
        return sp.hstack([texto, tabla], format="csr", dtype=np.float32).toarray()

    Mtr = transformar(Xtr)
    Mva = transformar(Xva)
    Mte = transformar(Xte)

    pesos = compute_class_weight(class_weight="balanced", classes=np.arange(4), y=ytr)
    pesos_clase = {i: float(p) for i, p in enumerate(pesos)}

    entrada = keras.Input(shape=(Mtr.shape[1],), name="tfidf_tabular")
    x = entrada
    for unidades, dropout in [(256, 0.3), (128, 0.3), (64, 0.2)]:
        x = layers.Dense(unidades, activation="relu")(x)
        x = layers.BatchNormalization()(x)
        x = layers.Dropout(dropout)(x)
    salida = layers.Dense(4, activation="softmax")(x)

    modelo = keras.Model(entrada, salida)
    modelo.compile(
        optimizer=keras.optimizers.AdamW(learning_rate=0.001, weight_decay=0.0001),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )

    callbacks = [
        keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True),
        keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=1),
    ]

    t0 = time.perf_counter()
    hist = modelo.fit(
        Mtr,
        ytr,
        validation_data=(Mva, yva),
        epochs=20,
        batch_size=256,
        class_weight=pesos_clase,
        callbacks=callbacks,
        verbose=2,
    )
    duracion = time.perf_counter() - t0

    pva = modelo.predict(Mva, batch_size=1024, verbose=0)
    pte = modelo.predict(Mte, batch_size=1024, verbose=0)

    res = {
        "escenario": nombre,
        "descripcion": descripcion,
        "incluir_calendario": incluir_calendario,
        "enmascarar_cvss": enmascarar_texto,
        "variables_entrada": int(Mtr.shape[1]),
        "parametros": int(modelo.count_params()),
        "epocas": len(hist.history["loss"]),
        "mejor_epoca": int(np.argmin(hist.history["val_loss"]) + 1),
        "tiempo_entrenamiento_s": round(duracion, 3),
        "validacion": evaluar(yva, pva),
        "prueba": evaluar(yte, pte),
    }

    print(
        f"  Prueba -> F1 macro={res['prueba']['f1_macro']:.4f} | "
        f"AUC={res['prueba']['auc_ovr_macro']:.4f} | "
        f"Rec CRIT={res['prueba']['recall_critical']:.4f} | "
        f"F1 alta={res['prueba']['f1_prioridad_alta']:.4f}"
    )

    del Mtr, Mva, Mte, modelo, pva, pte
    keras.backend.clear_session()
    gc.collect()
    return res


def graficar_ablacion(resultados):
    etiquetas = [
        "Base\ntemporal",
        "Sin\ncalendario",
        "Sin CVSS\nen texto",
        "Sin ambos\natajos",
    ]
    metricas = [
        ("f1_macro", "F1 macro"),
        ("auc_ovr_macro", "AUC OvR"),
        ("recall_critical", "Recall CRITICAL"),
        ("f1_prioridad_alta", "F1 prioridad alta"),
    ]

    x = np.arange(len(etiquetas))
    ancho = 0.19
    colores = ["#2b5c8f", "#4c956c", "#c8553d", "#6c5b7b"]

    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    for idx, (clave, titulo) in enumerate(metricas):
        valores = [r["prueba"][clave] for r in resultados]
        desplazamiento = (idx - 1.5) * ancho
        barras = ax.bar(x + desplazamiento, valores, ancho, label=titulo, color=colores[idx])
        for b in barras:
            h = b.get_height()
            ax.annotate(
                f"{h:.3f}",
                xy=(b.get_x() + b.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )

    ax.set_title("Ablacion de atajos no causales en prueba temporal (MLP, n = 26.072)")
    ax.set_xticks(x)
    ax.set_xticklabels(etiquetas)
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("Puntaje")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.14), frameon=False)
    plt.tight_layout()
    ruta_fig = SALIDA_FIG / "fig16_ablacion_atajos.png"
    plt.savefig(ruta_fig, dpi=160, bbox_inches="tight")
    plt.close()
    print("Grafico guardado en:", ruta_fig)


def main():
    print("=== ABLACION DE ATAJOS NO CAUSALES (FASE 4) ===")
    df = pd.read_csv(DATASET)
    df["fecha_temporal"] = pd.to_datetime(df["published_date"], errors="coerce", utc=True)
    df = df.dropna(subset=["fecha_temporal", "base_severity"])
    df = df[df["base_severity"].isin(MAPA_OBJETIVO)].copy()
    df = df[df["vuln_status"] != "Rejected"].copy()
    df = df.sort_values(["fecha_temporal", "cve_id"])
    df = df.drop_duplicates(subset=["description"], keep="first").copy()
    df["objetivo"] = df["base_severity"].map(MAPA_OBJETIVO).astype(int)

    inicio = pd.Timestamp("2026-01-01", tz="UTC")
    corte_val = pd.Timestamp("2026-08-01", tz="UTC")
    corte_test = pd.Timestamp("2026-09-01", tz="UTC")
    fin = pd.Timestamp("2026-12-01", tz="UTC")

    train = df[(df["fecha_temporal"] >= inicio) & (df["fecha_temporal"] < corte_val)].copy()
    val = df[(df["fecha_temporal"] >= corte_val) & (df["fecha_temporal"] < corte_test)].copy()
    test = df[(df["fecha_temporal"] >= corte_test) & (df["fecha_temporal"] < fin)].copy()

    conteo_cvss = {
        "entrenamiento": int(train["description"].fillna("").astype(str).map(contiene_cvss).sum()),
        "validacion": int(val["description"].fillna("").astype(str).map(contiene_cvss).sum()),
        "prueba": int(test["description"].fillna("").astype(str).map(contiene_cvss).sum()),
    }
    print("Registros con menciones CVSS en texto:", conteo_cvss)

    escenarios = [
        ("A_base_temporal", "MLP temporal con calendario y texto original", True, False),
        ("B_sin_calendario", "MLP temporal sin variables mes ni dia_sem", False, False),
        ("C_sin_cvss_texto", "MLP temporal con menciones CVSS enmascaradas en texto", True, True),
        ("D_sin_atajos", "MLP temporal sin calendario y con CVSS enmascarado", False, True),
    ]

    resultados = [
        ejecutar_escenario(nom, desc, train, val, test, cal, mask)
        for nom, desc, cal, mask in escenarios
    ]

    with DATASET.open("rb") as fh:
        sha256 = hashlib.file_digest(fh, "sha256").hexdigest()

    base_test = resultados[0]["prueba"]
    filas_csv = []
    for r in resultados:
        t = r["prueba"]
        filas_csv.append({
            "escenario": r["escenario"],
            "incluir_calendario": r["incluir_calendario"],
            "enmascarar_cvss": r["enmascarar_cvss"],
            "variables_entrada": r["variables_entrada"],
            "mejor_epoca": r["mejor_epoca"],
            "tiempo_s": r["tiempo_entrenamiento_s"],
            "accuracy": round(t["accuracy"], 4),
            "precision_macro": round(t["precision_macro"], 4),
            "recall_macro": round(t["recall_macro"], 4),
            "f1_macro": round(t["f1_macro"], 4),
            "delta_f1_macro": round(t["f1_macro"] - base_test["f1_macro"], 4),
            "auc_ovr_macro": round(t["auc_ovr_macro"], 4),
            "delta_auc": round(t["auc_ovr_macro"] - base_test["auc_ovr_macro"], 4),
            "recall_low": round(t["recall_low"], 4),
            "recall_critical": round(t["recall_critical"], 4),
            "delta_recall_critical": round(t["recall_critical"] - base_test["recall_critical"], 4),
            "f1_prioridad_alta": round(t["f1_prioridad_alta"], 4),
            "critical_en_prioridad_alta": round(t["critical_en_prioridad_alta"], 4),
            "errores_no_adyacentes_pct": t["errores_no_adyacentes_pct"],
        })

    df_res = pd.DataFrame(filas_csv)
    ruta_csv = SALIDA_TAB / "ablacion_atajos.csv"
    df_res.to_csv(ruta_csv, index=False)

    salida_json = {
        "fecha": datetime.now(timezone.utc).isoformat(),
        "semilla": SEMILLA,
        "sha256_dataset": sha256,
        "particiones": {
            "entrenamiento": len(train),
            "validacion": len(val),
            "prueba": len(test),
        },
        "menciones_cvss_detectadas": conteo_cvss,
        "resultados": resultados,
    }
    ruta_json = SALIDA_TAB / "ablacion_atajos.json"
    with ruta_json.open("w", encoding="utf-8") as fh:
        json.dump(salida_json, fh, indent=4, ensure_ascii=False)

    graficar_ablacion(resultados)

    print("\n=== RESUMEN COMPARATIVO (PRUEBA TEMPORAL) ===")
    print(df_res.to_string(index=False))
    print("\nArchivos generados:", ruta_csv, "y", ruta_json)


if __name__ == "__main__":
    main()