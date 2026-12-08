"""
entrenar_modelos.py - Seleccion de tecnicas, balanceo, arquitectura y refinamiento (Fase 3).

Etapas (todas usan SOLO entrenamiento para ajustar y SOLO validacion para comparar):
  1. Particion 70/15/15 estratificada sin descripciones duplicadas.
  2. Tecnica no supervisada: K-means sobre TF-IDF reducido (SVD), contrastada con la etiqueta.
  3. Tres tecnicas de Machine Learning: Regresion Logistica, SVM lineal y Random Forest.
  4. Tres arquitecturas de Deep Learning: MLP sobre TF-IDF, CNN-1D y Bi-LSTM sobre tokens.
  5. Tres tecnicas de balanceo (class_weight, SMOTE, submuestreo) frente a la linea base.
  6. Refinamiento de la arquitectura seleccionada (MLP) en cuatro iteraciones.
Salidas: outputs/tablas/*.csv, outputs/figuras/*.png, models/*
Ejecucion: python scripts/entrenar_modelos.py               (completo, aprox. 30 min en CPU de 2 nucleos)
           python scripts/entrenar_modelos.py --desde balanceo  (retoma desde la etapa 5 si las
                                                                  etapas 2-4 ya generaron sus salidas)
"""
import argparse
import os
import sys
import json
import time
import random
import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from comun import (cargar_datos, preparar_entradas, construir_tabular, construir_tfidf,
                   particionar, CLASES, SEMILLA, RUTA_MODELOS, RUTA_FIG, RUTA_TAB)

from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.decomposition import TruncatedSVD
from sklearn.cluster import MiniBatchKMeans
from sklearn.utils.class_weight import compute_class_weight
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             roc_auc_score, adjusted_rand_score, silhouette_score)
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
import tensorflow as tf
import keras
from keras import layers

parser = argparse.ArgumentParser()
parser.add_argument("--desde", choices=["inicio", "balanceo"], default="inicio")
DESDE = parser.parse_args().desde

for d in (RUTA_MODELOS, RUTA_FIG, RUTA_TAB):
    os.makedirs(d, exist_ok=True)
random.seed(SEMILLA); np.random.seed(SEMILLA); keras.utils.set_random_seed(SEMILLA)


# ----------------------------------------------------------------------------------------
# Metricas alineadas a los objetivos del proyecto
#   - F1 macro: trata por igual a las 4 clases (LOW y CRITICAL son minoritarias).
#   - Recall CRITICAL: un falso negativo critico deja sin parchar una falla grave.
#   - AUC OvR macro: capacidad de ordenar por riesgo, independiente del umbral.
#   - F1 "prioridad alta": vista binaria del SOC (HIGH o CRITICAL contra el resto).
# ----------------------------------------------------------------------------------------
def metricas(y_real, proba):
    pred = proba.argmax(1)
    alta_real, alta_pred = (y_real >= 2).astype(int), (pred >= 2).astype(int)
    return {
        "accuracy": accuracy_score(y_real, pred),
        "precision_macro": precision_score(y_real, pred, average="macro", zero_division=0),
        "recall_macro": recall_score(y_real, pred, average="macro"),
        "f1_macro": f1_score(y_real, pred, average="macro"),
        "auc_ovr_macro": roc_auc_score(y_real, proba, multi_class="ovr", average="macro"),
        "recall_critical": recall_score(y_real, pred, labels=[3], average="macro"),
        "f1_prioridad_alta": f1_score(alta_real, alta_pred),
    }


def registrar(filas, categoria, nombre, y_real, proba, t_entr, t_inf, extra=""):
    m = metricas(y_real, proba)
    m.update({"categoria": categoria, "modelo": nombre, "t_entrenamiento_s": round(t_entr, 1),
              "t_inferencia_ms_1000": round(t_inf / len(y_real) * 1000 * 1000, 2), "obs": extra})
    filas.append(m)
    print(f"  {nombre:<34} F1m={m['f1_macro']:.3f} AUC={m['auc_ovr_macro']:.3f} "
          f"RecCRIT={m['recall_critical']:.3f} t={t_entr:.0f}s")
    return m


# ======================================================================================
# 1. DATOS Y PARTICION
# ======================================================================================
print("== 1. Particion ==")
df = cargar_datos()
et, y_all, i_tr, i_va, i_te = particionar(df)
X_all = preparar_entradas(et)
Xtr, Xva = X_all.loc[i_tr], X_all.loc[i_va]
ytr, yva = y_all.loc[i_tr].values, y_all.loc[i_va].values
part = pd.DataFrame({c: pd.Series(y_all.loc[i]).map(dict(enumerate(CLASES))).value_counts().reindex(CLASES)
                     for c, i in [("entrenamiento", i_tr), ("validacion", i_va), ("prueba", i_te)]})
part.loc["TOTAL"] = part.sum()
part.to_csv(os.path.join(RUTA_TAB, "particion.csv"))
print(part)
json.dump({"etiquetados": int(df["base_severity"].notna().sum()), "sin_duplicados": len(et),
           "train": len(i_tr), "val": len(i_va), "test": len(i_te)},
          open(os.path.join(RUTA_TAB, "particion.json"), "w"), indent=2)

# Representaciones (ajustadas solo con entrenamiento -> sin fuga hacia validacion/prueba)
tfidf = construir_tfidf(20000)
tab = construir_tabular()
T_tr, T_va = tfidf.fit_transform(Xtr["texto"]), tfidf.transform(Xva["texto"])
B_tr, B_va = sp.csr_matrix(tab.fit_transform(Xtr)), sp.csr_matrix(tab.transform(Xva))
S_tr, S_va = sp.hstack([T_tr, B_tr]).tocsr(), sp.hstack([T_va, B_va]).tocsr()  # entrada modelos lineales
print("Dimension TF-IDF + tabular:", S_tr.shape)
pesos = compute_class_weight("balanced", classes=np.arange(4), y=ytr)
pesos_dict = dict(enumerate(pesos))
print("Pesos de clase (balanced):", np.round(pesos, 2))

svd = TruncatedSVD(200, random_state=SEMILLA)          # reduccion para RF y K-means
Z_tr, Z_va = svd.fit_transform(T_tr), svd.transform(T_va)
D_tr, D_va = np.hstack([Z_tr, B_tr.toarray()]), np.hstack([Z_va, B_va.toarray()])
joblib.dump({"tfidf": tfidf, "tabular": tab}, os.path.join(RUTA_MODELOS, "preprocesador.joblib"))

# 4a. Entradas para el MLP: TF-IDF de 5.000 terminos + variables tabulares
tfidf_mlp = construir_tfidf(5000).fit(Xtr["texto"])
M_tr = np.hstack([tfidf_mlp.transform(Xtr["texto"]).toarray(), B_tr.toarray()]).astype("float32")
M_va = np.hstack([tfidf_mlp.transform(Xva["texto"]).toarray(), B_va.toarray()]).astype("float32")
joblib.dump(tfidf_mlp, os.path.join(RUTA_MODELOS, "tfidf_mlp.joblib"))


def construir_mlp(n_in, capas=(256, 128, 64), dropout=(0.3, 0.3, 0.2), bn=True, opt="adamw", lr=1e-3):
    """Perceptron multicapa: entrada densa -> capas ReLU -> softmax de 4 clases."""
    x_in = keras.Input((n_in,), name="tfidf_tabular")
    x = x_in
    for u, d in zip(capas, dropout):
        x = layers.Dense(u, activation="relu")(x)
        if bn:
            x = layers.BatchNormalization()(x)
        if d:
            x = layers.Dropout(d)(x)
    out = layers.Dense(4, activation="softmax")(x)
    m = keras.Model(x_in, out)
    o = (keras.optimizers.AdamW(lr, weight_decay=1e-4) if opt == "adamw"
         else keras.optimizers.SGD(lr) if opt == "sgd" else keras.optimizers.Adam(lr))
    m.compile(optimizer=o, loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return m


def construir_secuencial(tipo):
    """CNN-1D o Bi-LSTM sobre embeddings de la descripcion, concatenados con la parte tabular."""
    tok = keras.Input((LARGO_SEQ,), dtype="int64", name="tokens")
    tabu = keras.Input((G_tr.shape[1],), name="tabular")
    e = layers.Embedding(VOCAB, 64, mask_zero=(tipo == "lstm"))(tok)
    if tipo == "cnn":   # filtros de 3 y 5 palabras capturan n-gramas locales ("remote code execution")
        h = layers.Concatenate()([layers.GlobalMaxPooling1D()(layers.Conv1D(128, k, activation="relu")(e))
                                  for k in (3, 5)])
    else:               # la LSTM bidireccional lee la descripcion en ambos sentidos
        h = layers.Bidirectional(layers.LSTM(48))(e)
    x = layers.Concatenate()([h, tabu])
    x = layers.Dropout(0.3)(layers.Dense(64, activation="relu")(x))
    out = layers.Dense(4, activation="softmax")(x)
    m = keras.Model([tok, tabu], out)
    m.compile(optimizer=keras.optimizers.Adam(1e-3), loss="sparse_categorical_crossentropy",
              metrics=["accuracy"])
    return m


def entrenar_keras(modelo, Xt, yt, Xv, yv, epocas, cw=pesos_dict, paciencia=3, reduce_lr=False):
    cbs = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=paciencia, restore_best_weights=True)]
    if reduce_lr:
        cbs.append(keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=1))
    t0 = time.time()
    if isinstance(Xt, keras.utils.PyDataset):   # el lote ya viene definido por el generador
        h = modelo.fit(Xt, validation_data=(Xv, yv), epochs=epocas, callbacks=cbs, verbose=2)
    else:
        h = modelo.fit(Xt, yt, validation_data=(Xv, yv), epochs=epocas, batch_size=256,
                       class_weight=cw, callbacks=cbs, verbose=2)
    return h.history, time.time() - t0


LARGO_SEQ, VOCAB = 160, 20000
filas = []

if DESDE == "inicio":
    # ======================================================================================
    # 2. TECNICA NO SUPERVISADA: K-MEANS (comparacion con el enfoque supervisado)
    #    Si los grupos naturales del texto coincidieran con la severidad, bastaria con
    #    agrupar; se mide con ARI y con un clasificador "cluster -> clase mayoritaria".
    # ======================================================================================
    print("== 2. No supervisado (K-means) ==")
    Zn_tr = Z_tr[:, :100] / np.linalg.norm(Z_tr[:, :100], axis=1, keepdims=True).clip(1e-9)
    Zn_va = Z_va[:, :100] / np.linalg.norm(Z_va[:, :100], axis=1, keepdims=True).clip(1e-9)
    km_filas = []
    rng = np.random.RandomState(SEMILLA); muestra = rng.choice(len(Zn_tr), 8000, replace=False)
    for k in [4, 8, 16, 32]:
        t0 = time.time()
        km = MiniBatchKMeans(k, random_state=SEMILLA, n_init=5, batch_size=4096).fit(Zn_tr)
        t_e = time.time() - t0
        c_tr, c_va = km.labels_, km.predict(Zn_va)
        # matriz cluster x clase con suavizado -> probabilidad de clase por cluster
        conteo = np.ones((k, 4))
        np.add.at(conteo, (c_tr, ytr), 1)
        prob_c = conteo / conteo.sum(1, keepdims=True)
        sil = silhouette_score(Zn_tr[muestra], c_tr[muestra])
        ari = adjusted_rand_score(yva, c_va)
        km_filas.append({"k": k, "silueta": round(sil, 3), "ARI_vs_severidad": round(ari, 3),
                         "f1_macro_val": round(f1_score(yva, prob_c[c_va].argmax(1), average="macro"), 3)})
        print("  ", km_filas[-1])
        if k == 16:
            t0 = time.time(); p = prob_c[km.predict(Zn_va)]; t_i = time.time() - t0
            registrar(filas, "No supervisado", "K-means (k=16) + clase mayoritaria", yva, p, t_e, t_i,
                      f"ARI={ari:.3f}")
    pd.DataFrame(km_filas).to_csv(os.path.join(RUTA_TAB, "kmeans.csv"), index=False)

    # ======================================================================================
    # 3. TRES TECNICAS DE MACHINE LEARNING (todas con class_weight='balanced')
    # ======================================================================================
    print("== 3. Machine Learning ==")
    ml = {}
    t0 = time.time()
    ml["RegLog"] = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced").fit(S_tr, ytr)
    t_e = time.time() - t0; t0 = time.time(); p = ml["RegLog"].predict_proba(S_va); t_i = time.time() - t0
    registrar(filas, "ML", "Regresion Logistica multinomial (L2)", yva, p, t_e, t_i, "TF-IDF 20k + tabular")

    t0 = time.time()
    ml["SVM"] = CalibratedClassifierCV(LinearSVC(C=0.3, class_weight="balanced"), cv=3).fit(S_tr, ytr)
    t_e = time.time() - t0; t0 = time.time(); p = ml["SVM"].predict_proba(S_va); t_i = time.time() - t0
    registrar(filas, "ML", "SVM lineal calibrada", yva, p, t_e, t_i, "kernel RBF descartado: O(n^2)")

    t0 = time.time()
    ml["RF"] = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, max_features="sqrt",
                                      class_weight="balanced_subsample", n_jobs=-1,
                                      random_state=SEMILLA).fit(D_tr, ytr)
    t_e = time.time() - t0; t0 = time.time(); p = ml["RF"].predict_proba(D_va); t_i = time.time() - t0
    registrar(filas, "ML", "Random Forest (200 arboles)", yva, p, t_e, t_i, "SVD-200 + tabular")
    joblib.dump(ml["RegLog"], os.path.join(RUTA_MODELOS, "reglog.joblib"))

    # ======================================================================================
    # 4. TRES ARQUITECTURAS DE DEEP LEARNING
    # ======================================================================================
    print("== 4. Deep Learning ==")
    # 4b. Entradas para CNN y Bi-LSTM: secuencias de tokens + tabular
    vect = layers.TextVectorization(max_tokens=VOCAB, output_sequence_length=LARGO_SEQ)
    vect.adapt(tf.data.Dataset.from_tensor_slices(Xtr["texto"].str.lower().values).batch(1024))
    Q_tr = vect(Xtr["texto"].str.lower().values).numpy()
    Q_va = vect(Xva["texto"].str.lower().values).numpy()
    G_tr, G_va = B_tr.toarray().astype("float32"), B_va.toarray().astype("float32")


    historias = {}
    for nombre, desc, construir, Xt, Xv, ep in [
        ("MLP", "MLP 256-128-64 (TF-IDF 5k + tabular)", lambda: construir_mlp(M_tr.shape[1]), M_tr, M_va, 20),
        ("CNN", "CNN-1D (embeddings + filtros 3/5)", lambda: construir_secuencial("cnn"), [Q_tr, G_tr], [Q_va, G_va], 10),
        ("BiLSTM", "Bi-LSTM 48 u. (embeddings)", lambda: construir_secuencial("lstm"), [Q_tr, G_tr], [Q_va, G_va], 6),
    ]:
        print(f"-- {desc}")
        m = construir()
        hist, t_e = entrenar_keras(m, Xt, ytr, Xv, yva, ep, paciencia=3 if nombre == "MLP" else 2)
        t0 = time.time(); p = m.predict(Xv, batch_size=1024, verbose=0); t_i = time.time() - t0
        registrar(filas, "DL", desc, yva, p, t_e, t_i,
                  f"{len(hist['loss'])} epocas; {m.count_params():,} parametros")
        historias[nombre] = hist

    comp = pd.DataFrame(filas)
    comp.round(4).to_csv(os.path.join(RUTA_TAB, "comparacion_modelos_val.csv"), index=False)

    # Curvas de convergencia de las 3 arquitecturas DL
    fig, axes = plt.subplots(1, 3, figsize=(11, 3))
    for ax, (n, h) in zip(axes, historias.items()):
        ax.plot(h["loss"], "o-", label="entrenamiento"); ax.plot(h["val_loss"], "s-", label="validacion")
        ax.set_title(n); ax.set_xlabel("epoca"); ax.set_ylabel("entropia cruzada")
    axes[0].legend()
    plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig07_convergencia_dl.png"), dpi=160); plt.close()

# ======================================================================================
# 5. TRES TECNICAS DE BALANCEO (sobre Regresion Logistica y sobre el MLP)
# ======================================================================================
print("== 5. Balanceo ==")
bal = []


def eval_bal(modelo_txt, tecnica, y_ref, proba, n_train, t):
    m = metricas(y_ref, proba)
    m.update({"modelo": modelo_txt, "tecnica": tecnica, "n_entrenamiento": n_train, "t_s": round(t, 1)})
    m["recall_low"] = recall_score(y_ref, proba.argmax(1), labels=[0], average="macro")
    bal.append(m)
    print(f"  {modelo_txt:<8} {tecnica:<26} F1m={m['f1_macro']:.3f} RecLOW={m['recall_low']:.3f} "
          f"RecCRIT={m['recall_critical']:.3f} n={n_train}")


# Ambos modelos usan la MISMA representacion (TF-IDF 5k + tabular) para aislar el efecto del
# balanceo. SMOTE se aplica sobre la matriz DISPERSA (float32): sobre la matriz densa la salida
# float64 supera la memoria disponible (8 GB). Solo el MLP la convierte a densa al entrenar.
# Se liberan las representaciones que ya no se usan y los resultados se guardan tras cada
# tecnica para poder retomar la ejecucion si se interrumpe.
del D_tr, D_va, Z_tr, Z_va, S_tr, S_va, T_tr, T_va
import gc; gc.collect()
smote = SMOTE(random_state=SEMILLA, k_neighbors=5)
rus = RandomUnderSampler(random_state=SEMILLA)
M_tr_sp, M_va_sp = sp.csr_matrix(M_tr), sp.csr_matrix(M_va)
ruta_bal = os.path.join(RUTA_TAB, "balanceo_val.csv")
previas = pd.read_csv(ruta_bal) if os.path.exists(ruta_bal) else pd.DataFrame(columns=["modelo", "tecnica"])
bal.extend(previas.to_dict("records"))
hechas = set(zip(previas["modelo"], previas["tecnica"]))


class LotesDispersos(keras.utils.PyDataset):
    """Entrega mini-lotes densos a partir de una matriz dispersa: evita copiar en memoria
    la matriz densa completa (necesario con SMOTE, que agrega ~34.000 filas sinteticas)."""
    def __init__(self, X, y, lote=256, **kw):
        super().__init__(**kw)
        self.X, self.y, self.lote = X, y, lote
        self.orden = np.random.RandomState(SEMILLA).permutation(X.shape[0])
    def __len__(self):
        return int(np.ceil(self.X.shape[0] / self.lote))
    def __getitem__(self, i):
        idx = self.orden[i * self.lote:(i + 1) * self.lote]
        return self.X[idx].toarray(), self.y[idx]
    def on_epoch_end(self):
        np.random.shuffle(self.orden)


for tecnica in ["0. Sin balanceo", "1. Ponderacion de clases", "2. SMOTE", "3. Submuestreo aleatorio"]:
    if ("RegLog", tecnica) in hechas and ("MLP", tecnica) in hechas:
        print("  (ya calculada)", tecnica); continue
    t_rem = time.time()
    if tecnica.startswith("2"):
        Xb, yb = smote.fit_resample(M_tr_sp, ytr)
    elif tecnica.startswith("3"):
        Xb, yb = rus.fit_resample(M_tr_sp, ytr)
    else:
        Xb, yb = M_tr_sp, ytr
    Xb = sp.csr_matrix(Xb, dtype="float32")
    t_rem = time.time() - t_rem
    usa_pesos = tecnica.startswith("1")
    # --- Regresion logistica
    if ("RegLog", tecnica) not in hechas:
        t0 = time.time()
        lr_b = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced" if usa_pesos else None)
        lr_b.fit(Xb, yb)
        eval_bal("RegLog", tecnica, yva, lr_b.predict_proba(M_va_sp), len(yb), time.time() - t0 + t_rem)
        pd.DataFrame(bal).round(4).to_csv(ruta_bal, index=False)
    # --- MLP (mini-lotes densificados desde la matriz dispersa)
    t0 = time.time()
    keras.utils.set_random_seed(SEMILLA)
    m = construir_mlp(M_tr.shape[1])
    if usa_pesos or Xb.shape[0] == M_tr.shape[0]:
        entrenar_keras(m, M_tr, ytr, M_va, yva, 20, cw=pesos_dict if usa_pesos else None)
    else:
        entrenar_keras(m, LotesDispersos(Xb, np.asarray(yb)), None, M_va, yva, 20, cw=None)
    eval_bal("MLP", tecnica, yva, m.predict(M_va, batch_size=1024, verbose=0), len(yb), time.time() - t0 + t_rem)
    del Xb, m
    keras.backend.clear_session(); gc.collect()
    pd.DataFrame(bal).round(4).to_csv(ruta_bal, index=False)
pd.DataFrame(bal).round(4).to_csv(ruta_bal, index=False)

# ======================================================================================
# 6. REFINAMIENTO DE LA ARQUITECTURA SELECCIONADA (MLP)
# ======================================================================================
print("== 6. Refinamiento MLP ==")
iteraciones = [
    ("It.1 Inicial: 2 capas 512-256, SGD lr=0.01, sin regularizacion",
     dict(capas=(512, 256), dropout=(0, 0), bn=False, opt="sgd", lr=0.01), False, 20),
    ("It.2 3 capas 256-128-64 + Dropout, Adam lr=0.001",
     dict(capas=(256, 128, 64), dropout=(0.3, 0.3, 0.2), bn=False, opt="adam", lr=1e-3), False, 20),
    ("It.3 + BatchNorm + AdamW + ReduceLROnPlateau",
     dict(capas=(256, 128, 64), dropout=(0.3, 0.3, 0.2), bn=True, opt="adamw", lr=1e-3), True, 20),
    ("It.4 Mas ancha 512-256-128 + BN + AdamW + ReduceLR",
     dict(capas=(512, 256, 128), dropout=(0.4, 0.3, 0.2), bn=True, opt="adamw", lr=1e-3), True, 20),
]
ref, hist_ref, mejor = [], {}, (-1, None, None)
for nombre, cfg, rlr, ep in iteraciones:
    keras.utils.set_random_seed(SEMILLA)
    m = construir_mlp(M_tr.shape[1], **cfg)
    h, t_e = entrenar_keras(m, M_tr, ytr, M_va, yva, ep, reduce_lr=rlr)
    p = m.predict(M_va, batch_size=1024, verbose=0)
    mt = metricas(yva, p)
    best = int(np.argmin(h["val_loss"]))
    fila = {"iteracion": nombre, "epocas": len(h["loss"]), "mejor_epoca": best + 1,
            "loss_entr": h["loss"][best], "loss_val": h["val_loss"][best],
            "brecha": h["val_loss"][best] - h["loss"][best], "t_s": round(t_e, 1),
            "parametros": m.count_params(), **mt}
    ref.append(fila); hist_ref[nombre.split()[0]] = h
    print(f"  {nombre[:45]:<45} F1m={mt['f1_macro']:.3f} lossV={fila['loss_val']:.3f} brecha={fila['brecha']:.3f}")
    if mt["f1_macro"] > mejor[0]:
        mejor = (mt["f1_macro"], nombre, m)
pd.DataFrame(ref).round(4).to_csv(os.path.join(RUTA_TAB, "refinamiento_mlp.csv"), index=False)
fig, axes = plt.subplots(1, len(hist_ref), figsize=(13, 3), sharey=True)
for ax, (n, h) in zip(axes, hist_ref.items()):
    ax.plot(h["loss"], "o-", ms=3, label="entrenamiento"); ax.plot(h["val_loss"], "s-", ms=3, label="validacion")
    ax.set_title(n); ax.set_xlabel("epoca")
axes[0].set_ylabel("entropia cruzada"); axes[0].legend()
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig08_refinamiento_mlp.png"), dpi=160); plt.close()

mejor[2].save(os.path.join(RUTA_MODELOS, "mlp_final.keras"))
json.dump({"iteracion_seleccionada": mejor[1], "f1_macro_val": mejor[0]},
          open(os.path.join(RUTA_TAB, "mlp_seleccion.json"), "w"), indent=2)
print("Modelo final guardado:", mejor[1])
print("Entrenamiento completado.")
