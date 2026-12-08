"""
Experimento con embeddings de dominio SecureBERT.
Proyecto ACIF104 - Equipo 4.
Responsable: Alvaro Vergara.
"""

import os
import json
import time
import hashlib
from pathlib import Path
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import torch
import transformers
import sklearn

from huggingface_hub import HfApi
from transformers import AutoTokenizer, AutoModel

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

from comun import MAPA_OBJETIVO, CLASES, SEMILLA


# Configuracion
RAIZ = Path(__file__).resolve().parent.parent
DATASET = RAIZ / "data/nist_cve_raw.csv"
SALIDA = RAIZ / "outputs/tablas"

MODELO_ID = "ehsanaghaei/SecureBERT"

MAX_TOKENS = 128
BATCH_SIZE = 32

SALIDA.mkdir(parents=True, exist_ok=True)

np.random.seed(SEMILLA)
torch.manual_seed(SEMILLA)
torch.set_num_threads(4)


# 1. Carga del dataset
print("=== EMBEDDINGS DE DOMINIO ACIF104 ===")

df = pd.read_csv(DATASET)

df["fecha"] = pd.to_datetime(
    df["published_date"],
    errors="coerce",
    utc=True
)

df = df.dropna(
    subset=["fecha", "description", "base_severity"]
)

df = df[
    df["base_severity"].isin(MAPA_OBJETIVO)
].copy()

df = df[
    df["vuln_status"] != "Rejected"
].copy()

df = df.sort_values(["fecha", "cve_id"])

df = df.drop_duplicates(
    subset=["description"],
    keep="first"
).copy()

df["objetivo"] = df["base_severity"].map(
    MAPA_OBJETIVO
).astype(int)


# 2. Particion temporal
inicio = pd.Timestamp("2026-01-01", tz="UTC")
corte_val = pd.Timestamp("2026-08-01", tz="UTC")
corte_test = pd.Timestamp("2026-09-01", tz="UTC")
fin = pd.Timestamp("2026-12-01", tz="UTC")

train = df[
    (df["fecha"] >= inicio)
    & (df["fecha"] < corte_val)
]

val = df[
    (df["fecha"] >= corte_val)
    & (df["fecha"] < corte_test)
]

test = df[
    (df["fecha"] >= corte_test)
    & (df["fecha"] < fin)
]


def seleccionar_muestra(datos, cantidad):

    muestra, _ = train_test_split(
        datos,
        train_size=cantidad,
        stratify=datos["objetivo"],
        random_state=SEMILLA
    )

    muestra = muestra.sort_values(
        ["fecha", "cve_id"]
    ).reset_index(drop=True)

    if muestra["objetivo"].nunique() != 4:
        raise ValueError(
            "La muestra no contiene las cuatro clases"
        )

    return muestra


train = seleccionar_muestra(train, 2000)
val = seleccionar_muestra(val, 500)
test = seleccionar_muestra(test, 500)

assert train["fecha"].max() < val["fecha"].min()
assert val["fecha"].max() < test["fecha"].min()

assert not set(train["description"]) & set(val["description"])
assert not set(train["description"]) & set(test["description"])
assert not set(val["description"]) & set(test["description"])

textos_train = train["description"].astype(str).tolist()
textos_val = val["description"].astype(str).tolist()
textos_test = test["description"].astype(str).tolist()

ytr = train["objetivo"].to_numpy()
yva = val["objetivo"].to_numpy()
yte = test["objetivo"].to_numpy()

print("Entrenamiento:", len(train))
print("Validacion:", len(val))
print("Prueba:", len(test))


# 3. Funcion de evaluacion
def evaluar(y, probabilidades):

    pred = probabilidades.argmax(axis=1)

    return {
        "accuracy": float(
            accuracy_score(y, pred)
        ),
        "precision_macro": float(
            precision_score(
                y, pred,
                average="macro",
                zero_division=0
            )
        ),
        "recall_macro": float(
            recall_score(
                y, pred,
                average="macro",
                zero_division=0
            )
        ),
        "f1_macro": float(
            f1_score(
                y, pred,
                average="macro",
                zero_division=0
            )
        ),
        "auc_ovr_macro": float(
            roc_auc_score(
                y, probabilidades,
                multi_class="ovr",
                average="macro"
            )
        ),
        "recall_critical": float(
            recall_score(
                y, pred,
                labels=[3],
                average="macro",
                zero_division=0
            )
        ),
        "f1_prioridad_alta": float(
            f1_score(
                y >= 2,
                pred >= 2,
                zero_division=0
            )
        )
    }


def clasificador():

    return LogisticRegression(
        C=4.0,
        max_iter=2000,
        class_weight="balanced",
        random_state=SEMILLA
    )


# 4. Linea base TF-IDF
print("\nEntrenando linea base TF-IDF...")

inicio_tfidf = time.perf_counter()

tfidf = TfidfVectorizer(
    max_features=5000,
    ngram_range=(1, 2),
    min_df=3,
    sublinear_tf=True
)

Ttr = tfidf.fit_transform(textos_train)
Tva = tfidf.transform(textos_val)
Tte = tfidf.transform(textos_test)

modelo_tfidf = clasificador()
modelo_tfidf.fit(Ttr, ytr)

tiempo_tfidf = time.perf_counter() - inicio_tfidf

pva_tfidf = modelo_tfidf.predict_proba(Tva)
pte_tfidf = modelo_tfidf.predict_proba(Tte)


# 5. Carga de SecureBERT
print("\nDescargando SecureBERT...")

revision = os.environ.get("SECUREBERT_REVISION")

if not revision:
    revision = HfApi().model_info(MODELO_ID).sha

tokenizador = AutoTokenizer.from_pretrained(
    MODELO_ID,
    revision=revision,
    trust_remote_code=False
)

encoder = AutoModel.from_pretrained(
    MODELO_ID,
    revision=revision,
    trust_remote_code=False
)

encoder.eval()
encoder.to("cpu")

for parametro in encoder.parameters():
    parametro.requires_grad = False


# 6. Extraccion de embeddings
def generar_embeddings(textos, nombre):

    vectores = []

    print("\nProcesando:", nombre)

    for i in range(0, len(textos), BATCH_SIZE):

        lote = textos[i:i + BATCH_SIZE]

        entradas = tokenizador(
            lote,
            padding=True,
            truncation=True,
            max_length=MAX_TOKENS,
            return_tensors="pt"
        )

        with torch.inference_mode():

            salida = encoder(**entradas)

            estados = salida.last_hidden_state

            mascara = entradas[
                "attention_mask"
            ].unsqueeze(-1)

            # Mean pooling sin tokens de relleno
            embedding = (
                estados * mascara
            ).sum(dim=1) / mascara.sum(
                dim=1
            ).clamp(min=1)

            embedding = torch.nn.functional.normalize(
                embedding,
                p=2,
                dim=1
            )

        vectores.append(
            embedding.cpu().numpy()
        )

        if (i // BATCH_SIZE) % 10 == 0:
            print(
                f"  {min(i + BATCH_SIZE, len(textos))}"
                f"/{len(textos)} CVE"
            )

    return np.vstack(vectores)


inicio_embeddings = time.perf_counter()

Etr = generar_embeddings(
    textos_train, "entrenamiento"
)

Eva = generar_embeddings(
    textos_val, "validacion"
)

Ete = generar_embeddings(
    textos_test, "prueba"
)

tiempo_embeddings = (
    time.perf_counter() - inicio_embeddings
)

print("Dimension embeddings:", Etr.shape[1])


# 7. Entrenar clasificador SecureBERT
print("\nEntrenando clasificador SecureBERT...")

inicio_clasificador = time.perf_counter()

modelo_bert = clasificador()
modelo_bert.fit(Etr, ytr)

tiempo_clasificador = (
    time.perf_counter() - inicio_clasificador
)

pva_bert = modelo_bert.predict_proba(Eva)
pte_bert = modelo_bert.predict_proba(Ete)


# 8. Comparacion experimental
resultados = []

for nombre, pva, pte in [
    ("TF-IDF", pva_tfidf, pte_tfidf),
    ("SecureBERT", pva_bert, pte_bert)
]:

    resultados.append({
        "modelo": nombre,
        "conjunto": "validacion",
        **evaluar(yva, pva)
    })

    resultados.append({
        "modelo": nombre,
        "conjunto": "prueba",
        **evaluar(yte, pte)
    })

tabla = pd.DataFrame(resultados)

print("\n=== RESULTADOS COMPARATIVOS ===")
print(tabla.to_string(index=False))


# 9. Guardar evidencia
tabla.to_csv(
    SALIDA / "comparacion_embeddings.csv",
    index=False
)

for nombre, probabilidades in [
    ("tfidf", pte_tfidf),
    ("securebert", pte_bert)
]:

    matriz = confusion_matrix(
        yte,
        probabilidades.argmax(axis=1),
        labels=np.arange(4)
    )

    pd.DataFrame(
        matriz,
        index=CLASES,
        columns=CLASES
    ).to_csv(
        SALIDA / f"confusion_embeddings_{nombre}.csv"
    )

muestras = []

for nombre, datos in [
    ("entrenamiento", train),
    ("validacion", val),
    ("prueba", test)
]:

    muestra = datos[
        ["cve_id", "fecha", "objetivo"]
    ].copy()

    muestra["conjunto"] = nombre
    muestras.append(muestra)

pd.concat(muestras).to_csv(
    SALIDA / "muestra_embeddings.csv",
    index=False
)

with DATASET.open("rb") as archivo:
    hash_dataset = hashlib.file_digest(
        archivo, "sha256"
    ).hexdigest()

evidencia = {
    "fecha": datetime.now(timezone.utc).isoformat(),
    "responsable": "Alvaro Vergara",
    "modelo_preentrenado": MODELO_ID,
    "revision": revision,
    "encoder_congelado": True,
    "sha256_dataset": hash_dataset,
    "semilla": SEMILLA,
    "max_tokens": MAX_TOKENS,
    "batch_size": BATCH_SIZE,
    "dimension_embeddings": int(Etr.shape[1]),
    "versiones": {
        "torch": str(torch.__version__),
        "transformers": transformers.__version__,
        "scikit_learn": sklearn.__version__
    },
    "registros": {
        "entrenamiento": len(train),
        "validacion": len(val),
        "prueba": len(test)
    },
    "tiempos_segundos": {
        "tfidf_y_entrenamiento": tiempo_tfidf,
        "extraccion_embeddings": tiempo_embeddings,
        "entrenamiento_clasificador": tiempo_clasificador
    },
    "resultados": resultados,
    "limitaciones": [
        "Experimento piloto sobre una muestra de 3000 CVE.",
        "Ambos modelos utilizan solamente la descripcion.",
        "SecureBERT permanece congelado, sin fine-tuning.",
        "Las descripciones se truncan a 128 tokens en SecureBERT.",
        "Dataset estatico con posibles atajos CVSS en el texto."
    ]
}

with (
    SALIDA / "experimento_embeddings.json"
).open("w", encoding="utf-8") as archivo:

    json.dump(
        evidencia,
        archivo,
        indent=4,
        ensure_ascii=False
    )

print("\nExperimento finalizado.")
print("Resultados guardados en:", SALIDA)