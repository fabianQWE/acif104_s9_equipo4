"""
Validacion temporal del modelo MLP refinado.
Proyecto ACIF104 - Equipo 4.
Responsable: Alvaro Vergara.

Entrenamiento: enero a julio de 2026.
Validacion: agosto de 2026.
Prueba: septiembre a noviembre de 2026.
"""

import os
import json
import time
import hashlib
from pathlib import Path

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"

import numpy as np
import pandas as pd
import scipy.sparse as sp
import keras

from keras import layers

from sklearn.utils.class_weight import compute_class_weight

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

from comun import (
    preparar_entradas,
    construir_tabular,
    construir_tfidf,
    MAPA_OBJETIVO,
    CLASES,
    SEMILLA
)


# Configuracion
RAIZ = Path(__file__).resolve().parent.parent

DATASET = RAIZ / "data/nist_cve_raw.csv"

SALIDA = RAIZ / "outputs/tablas"

SALIDA.mkdir(parents=True, exist_ok=True)

keras.utils.set_random_seed(SEMILLA)


# 1. Carga y depuracion del dataset
print("=== VALIDACION TEMPORAL ACIF104 ===")

df = pd.read_csv(DATASET)

df["fecha_temporal"] = pd.to_datetime(
    df["published_date"],
    errors="coerce",
    utc=True
)

df = df.dropna(
    subset=["fecha_temporal", "base_severity"]
)

df = df[
    df["base_severity"].isin(MAPA_OBJETIVO)
].copy()

df = df[
    df["vuln_status"] != "Rejected"
].copy()

df = df.sort_values(
    ["fecha_temporal", "cve_id"]
)

# Conservar la primera descripcion etiquetada
# cronologicamente, evitando duplicados entre conjuntos.
df = df.drop_duplicates(
    subset=["description"],
    keep="first"
).copy()

df["objetivo"] = df["base_severity"].map(
    MAPA_OBJETIVO
).astype(int)


# 2. Particion cronologica
inicio = pd.Timestamp("2026-01-01", tz="UTC")
corte_val = pd.Timestamp("2026-08-01", tz="UTC")
corte_test = pd.Timestamp("2026-09-01", tz="UTC")
fin = pd.Timestamp("2026-12-01", tz="UTC")

train = df[
    (df["fecha_temporal"] >= inicio)
    & (df["fecha_temporal"] < corte_val)
].copy()

val = df[
    (df["fecha_temporal"] >= corte_val)
    & (df["fecha_temporal"] < corte_test)
].copy()

test = df[
    (df["fecha_temporal"] >= corte_test)
    & (df["fecha_temporal"] < fin)
].copy()


def describir_particion(datos):

    if datos.empty:
        raise ValueError("Particion vacia")

    conteo = datos["objetivo"].value_counts()

    return {
        "registros": len(datos),
        "fecha_minima": str(
            datos["fecha_temporal"].min()
        ),
        "fecha_maxima": str(
            datos["fecha_temporal"].max()
        ),
        "clases": {
            nombre: int(conteo.get(i, 0))
            for i, nombre in enumerate(CLASES)
        }
    }


particiones = {
    "entrenamiento": describir_particion(train),
    "validacion": describir_particion(val),
    "prueba": describir_particion(test)
}

for nombre, info in particiones.items():
    print(nombre, info)

    if min(info["clases"].values()) == 0:
        raise ValueError(
            f"Falta una clase en {nombre}"
        )

# Verificar separacion cronologica
assert train["fecha_temporal"].max() < (
    val["fecha_temporal"].min()
)

assert val["fecha_temporal"].max() < (
    test["fecha_temporal"].min()
)

# Verificar que no se compartan descripciones
assert not (
    set(train["description"])
    & set(val["description"])
)

assert not (
    set(train["description"])
    & set(test["description"])
)

assert not (
    set(val["description"])
    & set(test["description"])
)


# 3. Preprocesamiento
print("\nPreparando variables predictoras...")

Xtr = preparar_entradas(train)
Xva = preparar_entradas(val)
Xte = preparar_entradas(test)

ytr = train["objetivo"].to_numpy()
yva = val["objetivo"].to_numpy()
yte = test["objetivo"].to_numpy()

tfidf = construir_tfidf(5000)

tfidf.set_params(dtype=np.float32)

tabular = construir_tabular()

# Ajustar exclusivamente con entrenamiento
tfidf.fit(Xtr["texto"])
tabular.fit(Xtr)


def transformar(datos):

    texto = tfidf.transform(datos["texto"])

    tabla = sp.csr_matrix(
        tabular.transform(datos),
        dtype=np.float32
    )

    return sp.hstack(
        [texto, tabla],
        format="csr",
        dtype=np.float32
    ).toarray()


Mtr = transformar(Xtr)
Mva = transformar(Xva)
Mte = transformar(Xte)

print("Dimension de entrada:", Mtr.shape[1])

pesos = compute_class_weight(
    class_weight="balanced",
    classes=np.arange(4),
    y=ytr
)

pesos_clase = {
    i: float(peso)
    for i, peso in enumerate(pesos)
}


# 4. Arquitectura MLP refinada
print("\nConstruyendo MLP refinado...")

entrada = keras.Input(
    shape=(Mtr.shape[1],),
    name="tfidf_tabular"
)

x = entrada

for unidades, dropout in [
    (256, 0.3),
    (128, 0.3),
    (64, 0.2)
]:

    x = layers.Dense(
        unidades,
        activation="relu"
    )(x)

    x = layers.BatchNormalization()(x)

    x = layers.Dropout(dropout)(x)

salida = layers.Dense(
    4,
    activation="softmax"
)(x)

modelo = keras.Model(entrada, salida)

modelo.compile(
    optimizer=keras.optimizers.AdamW(
        learning_rate=0.001,
        weight_decay=0.0001
    ),
    loss="sparse_categorical_crossentropy",
    metrics=["accuracy"]
)

callbacks = [
    keras.callbacks.EarlyStopping(
        monitor="val_loss",
        patience=3,
        restore_best_weights=True
    ),
    keras.callbacks.ReduceLROnPlateau(
        monitor="val_loss",
        factor=0.5,
        patience=1
    )
]


# 5. Entrenamiento
print("\nIniciando entrenamiento temporal...")

inicio_entrenamiento = time.perf_counter()

historial = modelo.fit(
    Mtr,
    ytr,
    validation_data=(Mva, yva),
    epochs=20,
    batch_size=256,
    class_weight=pesos_clase,
    callbacks=callbacks,
    verbose=2
)

tiempo_entrenamiento = (
    time.perf_counter()
    - inicio_entrenamiento
)


# 6. Evaluacion
def evaluar(y_real, probabilidades):

    pred = probabilidades.argmax(axis=1)

    return {
        "accuracy": float(
            accuracy_score(y_real, pred)
        ),
        "precision_macro": float(
            precision_score(
                y_real,
                pred,
                average="macro",
                zero_division=0
            )
        ),
        "recall_macro": float(
            recall_score(
                y_real,
                pred,
                average="macro",
                zero_division=0
            )
        ),
        "f1_macro": float(
            f1_score(
                y_real,
                pred,
                average="macro",
                zero_division=0
            )
        ),
        "auc_ovr_macro": float(
            roc_auc_score(
                y_real,
                probabilidades,
                multi_class="ovr",
                average="macro"
            )
        ),
        "recall_critical": float(
            recall_score(
                y_real,
                pred,
                labels=[3],
                average="macro",
                zero_division=0
            )
        ),
        "f1_prioridad_alta": float(
            f1_score(
                y_real >= 2,
                pred >= 2,
                zero_division=0
            )
        )
    }


pva = modelo.predict(
    Mva,
    batch_size=1024,
    verbose=0
)

pte = modelo.predict(
    Mte,
    batch_size=1024,
    verbose=0
)

metricas_val = evaluar(yva, pva)
metricas_test = evaluar(yte, pte)

predicciones = pte.argmax(axis=1)

matriz = confusion_matrix(
    yte,
    predicciones,
    labels=np.arange(4)
)


# 7. Guardar evidencia experimental
resultados = {
    "responsable": "Alvaro Vergara",
    "modelo": "MLP refinado temporal",
    "semilla": SEMILLA,
    "sha256_dataset": hashlib.file_digest(
        DATASET.open("rb"),
        "sha256"
    ).hexdigest(),
    "particiones": particiones,
    "variables_entrada": int(Mtr.shape[1]),
    "parametros": modelo.count_params(),
    "epocas": len(historial.history["loss"]),
    "mejor_epoca": int(
        np.argmin(historial.history["val_loss"]) + 1
    ),
    "tiempo_entrenamiento_s": round(
        tiempo_entrenamiento, 3
    ),
    "validacion": metricas_val,
    "prueba": metricas_test,
    "matriz_confusion": matriz.tolist(),
    "historial_entrenamiento": historial.history,
    "limitacion": (
        "Evaluacion retrospectiva por fecha de "
        "publicacion sobre un dataset estatico; "
        "no garantiza disponibilidad historica "
        "de las etiquetas y los metadatos."
    )
}

with (
    SALIDA / "validacion_temporal.json"
).open("w", encoding="utf-8") as archivo:

    json.dump(
        resultados,
        archivo,
        indent=4,
        ensure_ascii=False
    )

pd.DataFrame(
    [metricas_val, metricas_test],
    index=["validacion", "prueba"]
).to_csv(
    SALIDA / "metricas_temporales.csv",
    index_label="conjunto"
)

pd.DataFrame(
    matriz,
    index=CLASES,
    columns=CLASES
).to_csv(
    SALIDA / "matriz_confusion_temporal.csv"
)

reporte = classification_report(
    yte,
    predicciones,
    labels=np.arange(4),
    target_names=CLASES,
    output_dict=True,
    zero_division=0
)

pd.DataFrame(reporte).transpose().to_csv(
    SALIDA / "reporte_temporal_por_clase.csv"
)

pd.DataFrame(historial.history).to_csv(
    SALIDA / "historial_temporal.csv",
    index=False
)

print("\n=== RESULTADOS DE VALIDACION ===")
print(json.dumps(metricas_val, indent=4))

print("\n=== RESULTADOS DE PRUEBA ===")
print(json.dumps(metricas_test, indent=4))

print("\nMatriz de confusion:")
print(matriz)

print("\nTiempo de entrenamiento:",
      round(tiempo_entrenamiento, 3), "segundos")

print("\nValidacion temporal finalizada.")
print("Resultados guardados en:", SALIDA)