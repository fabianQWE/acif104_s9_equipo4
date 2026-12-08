"""
evaluar_modelos.py - Evaluacion final con datos NO vistos y explicabilidad SHAP (Fase 3).

Requiere haber ejecutado antes scripts/entrenar_modelos.py (usa los modelos de models/).
  1. Reconstruye exactamente la misma particion (misma semilla) y toma el conjunto de PRUEBA.
  2. Evalua el MLP seleccionado y la Regresion Logistica (modelo de respaldo).
  3. Genera matriz de confusion, curvas ROC y Precision-Recall por clase.
  4. SHAP global (importancia media) y local (casos particulares) sobre el MLP.
  5. Aplica el modelo a los CVE reales sin calificacion (valor operativo).
Salidas: outputs/tablas/test_*.csv, outputs/figuras/fig09-fig13, outputs/tablas/shap_*.csv,
         data/ejemplo_lote_sin_calificar.csv
"""
import os
import sys
import json
import time
import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from comun import (cargar_datos, preparar_entradas, particionar, conjunto_inferencia,
                   CLASES, SEMILLA, RUTA_MODELOS, RUTA_FIG, RUTA_TAB, RUTA_DATOS)
from sklearn.metrics import (classification_report, confusion_matrix, roc_curve, auc,
                             precision_recall_curve, average_precision_score,
                             f1_score, roc_auc_score, recall_score, precision_score, accuracy_score)

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
import keras
import shap

np.random.seed(SEMILLA)
COLORES = ["#7fb069", "#e0a458", "#d1495b", "#6a0d1f"]

# ---------------------------------------------------------------- datos de prueba
df = cargar_datos()
et, y_all, i_tr, i_va, i_te = particionar(df)
X_all = preparar_entradas(et)
Xtr, Xte, yte = X_all.loc[i_tr], X_all.loc[i_te], y_all.loc[i_te].values
pre = joblib.load(os.path.join(RUTA_MODELOS, "preprocesador.joblib"))
tfidf_mlp = joblib.load(os.path.join(RUTA_MODELOS, "tfidf_mlp.joblib"))
mlp = keras.models.load_model(os.path.join(RUTA_MODELOS, "mlp_final.keras"))
reglog = joblib.load(os.path.join(RUTA_MODELOS, "reglog.joblib"))
nombres_tab = list(pre["tabular"].get_feature_names_out())
nombres_mlp = [f"txt:{t}" for t in tfidf_mlp.get_feature_names_out()] + nombres_tab


def entrada_mlp(X):
    return np.hstack([tfidf_mlp.transform(X["texto"]).toarray(),
                      pre["tabular"].transform(X).toarray()]).astype("float32")


def entrada_lineal(X):
    return sp.hstack([pre["tfidf"].transform(X["texto"]), pre["tabular"].transform(X)]).tocsr()


M_te = entrada_mlp(Xte)
t0 = time.time(); p_mlp = mlp.predict(M_te, batch_size=1024, verbose=0); t_mlp = time.time() - t0
t0 = time.time(); p_lr = reglog.predict_proba(entrada_lineal(Xte)); t_lr = time.time() - t0
print(f"Conjunto de prueba: {len(yte)} CVE no vistos")

# ---------------------------------------------------------------- metricas globales y por clase
filas = []
for nombre, p, t in [("MLP refinado (seleccionado)", p_mlp, t_mlp), ("Regresion Logistica (respaldo)", p_lr, t_lr)]:
    pred = p.argmax(1)
    filas.append({"modelo": nombre, "accuracy": accuracy_score(yte, pred),
                  "precision_macro": precision_score(yte, pred, average="macro"),
                  "recall_macro": recall_score(yte, pred, average="macro"),
                  "f1_macro": f1_score(yte, pred, average="macro"),
                  "f1_ponderado": f1_score(yte, pred, average="weighted"),
                  "auc_ovr_macro": roc_auc_score(yte, p, multi_class="ovr", average="macro"),
                  "f1_prioridad_alta": f1_score(yte >= 2, pred >= 2),
                  "recall_prioridad_alta": recall_score(yte >= 2, pred >= 2),
                  "precision_prioridad_alta": precision_score(yte >= 2, pred >= 2),
                  "errores_no_adyacentes_pct": float(np.mean(np.abs(pred - yte) >= 2) * 100),
                  "ms_por_cve": t / len(yte) * 1000})
pd.DataFrame(filas).round(4).to_csv(os.path.join(RUTA_TAB, "test_global.csv"), index=False)
print(pd.DataFrame(filas).round(3).T)

rep = classification_report(yte, p_mlp.argmax(1), target_names=CLASES, output_dict=True)
por_clase = pd.DataFrame(rep).T.loc[CLASES, ["precision", "recall", "f1-score", "support"]]
por_clase["auc_ovr"] = [roc_auc_score(yte == k, p_mlp[:, k]) for k in range(4)]
por_clase["ap_pr"] = [average_precision_score(yte == k, p_mlp[:, k]) for k in range(4)]
por_clase.round(4).to_csv(os.path.join(RUTA_TAB, "test_por_clase_mlp.csv"))
print(por_clase.round(3))

# ---------------------------------------------------------------- figura 9: matriz de confusion
cm = confusion_matrix(yte, p_mlp.argmax(1))
pd.DataFrame(cm, index=CLASES, columns=CLASES).to_csv(os.path.join(RUTA_TAB, "test_matriz_confusion.csv"))
fig, axes = plt.subplots(1, 2, figsize=(10, 3.8))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=CLASES, yticklabels=CLASES, ax=axes[0], cbar=False)
axes[0].set_title("Conteos"); axes[0].set_xlabel("predicho"); axes[0].set_ylabel("real")
sns.heatmap(cm / cm.sum(1, keepdims=True), annot=True, fmt=".2f", cmap="Blues", xticklabels=CLASES,
            yticklabels=CLASES, ax=axes[1], cbar=False)
axes[1].set_title("Normalizada por fila (recall)"); axes[1].set_xlabel("predicho"); axes[1].set_ylabel("")
plt.suptitle("Matriz de confusion - MLP refinado (prueba, n=%d)" % len(yte))
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig09_matriz_confusion.png"), dpi=160); plt.close()

# ---------------------------------------------------------------- figura 10: ROC y Precision-Recall
fig, axes = plt.subplots(1, 2, figsize=(10, 3.8))
for k, c in enumerate(CLASES):
    fpr, tpr, _ = roc_curve(yte == k, p_mlp[:, k])
    axes[0].plot(fpr, tpr, color=COLORES[k], label=f"{c} (AUC={auc(fpr, tpr):.3f})")
    pr, rc, _ = precision_recall_curve(yte == k, p_mlp[:, k])
    axes[1].plot(rc, pr, color=COLORES[k], label=f"{c} (AP={average_precision_score(yte == k, p_mlp[:, k]):.3f})")
    axes[1].axhline((yte == k).mean(), color=COLORES[k], ls=":", lw=0.8)
axes[0].plot([0, 1], [0, 1], "k--", lw=0.8)
axes[0].set_xlabel("tasa de falsos positivos"); axes[0].set_ylabel("tasa de verdaderos positivos"); axes[0].set_title("ROC (uno contra el resto)")
axes[1].set_xlabel("recall"); axes[1].set_ylabel("precision"); axes[1].set_title("Precision-Recall (punteado = azar)")
for a in axes:
    a.legend(fontsize=7)
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig10_roc_pr.png"), dpi=160); plt.close()

# ---------------------------------------------------------------- SHAP (expected gradients)
# GradientExplainer aproxima los valores de Shapley integrando gradientes sobre una muestra
# de referencia (200 CVE de entrenamiento). Se explica la probabilidad de cada clase.
print("Calculando SHAP...")
M_bg = entrada_mlp(Xtr.sample(200, random_state=SEMILLA))
idx = np.random.RandomState(SEMILLA).choice(len(M_te), 400, replace=False)
expl = shap.GradientExplainer(mlp, M_bg)
sv = np.array(expl.shap_values(M_te[idx], nsamples=100))        # (n, variables, clases)
imp = pd.DataFrame({c: np.abs(sv[:, :, k]).mean(0) for k, c in enumerate(CLASES)}, index=nombres_mlp)
imp["total"] = imp.sum(1)
imp.sort_values("total", ascending=False).head(40).round(5).to_csv(os.path.join(RUTA_TAB, "shap_global_top40.csv"))
# direccion media del efecto hacia CRITICAL (SHAP promedio con signo, positivo = eleva el riesgo)
crit = pd.Series(sv[:, :, 3].mean(0), index=nombres_mlp).sort_values()
pd.concat([crit.head(15), crit.tail(15)]).round(5).to_csv(os.path.join(RUTA_TAB, "shap_direccion_critical.csv"))

top = imp.sort_values("total", ascending=False).head(20)
fig, ax = plt.subplots(figsize=(7.5, 5.2))
izq = np.zeros(len(top))
for k, c in enumerate(CLASES):
    ax.barh(top.index[::-1], top[c].values[::-1], left=izq[::-1], color=COLORES[k], label=c)
    izq = izq + top[c].values
ax.set_xlabel("media |SHAP| (aporte a la probabilidad de cada clase)")
ax.set_title("SHAP global - 20 variables mas influyentes (MLP)"); ax.legend(fontsize=7)
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig11_shap_global.png"), dpi=160); plt.close()

base = mlp.predict(M_bg, verbose=0).mean(0)
# Artefactos para el backend: fondo SHAP y distribucion de referencia para detectar deriva
np.save(os.path.join(RUTA_MODELOS, "fondo_shap.npy"), M_bg[:60])
ref_clases = np.bincount(p_mlp.argmax(1), minlength=4) / len(p_mlp)
ref_largo = np.histogram(Xte["largo_desc"], bins=10)
json.dump({"clases_predichas": ref_clases.tolist(), "largo_bins": ref_largo[1].tolist(),
           "largo_frec": (ref_largo[0] / ref_largo[0].sum()).tolist()},
          open(os.path.join(RUTA_MODELOS, "referencia_monitoreo.json"), "w"), indent=2)
pred_s, real_s = p_mlp[idx].argmax(1), yte[idx]
casos = {"A_critico_acertado": np.where((real_s == 3) & (pred_s == 3))[0][0],
         "B_critico_no_detectado": np.where((real_s == 3) & (pred_s < 3))[0][0],
         "C_low_acertado": np.where((real_s == 0) & (pred_s == 0))[0][0]}
fig, axes = plt.subplots(1, 3, figsize=(14, 4.2))
locales = []
for ax, (nom, j) in zip(axes, casos.items()):
    k = pred_s[j] if nom != "B_critico_no_detectado" else 3   # en el error se explica la clase real
    contrib = pd.Series(sv[j, :, k], index=nombres_mlp)
    top_l = contrib.reindex(contrib.abs().sort_values(ascending=False).index[:10])
    cve = et.loc[Xte.index[idx[j]], "cve_id"]
    locales.append({"caso": nom, "cve_id": cve, "real": CLASES[real_s[j]], "predicho": CLASES[pred_s[j]],
                    "clase_explicada": CLASES[k], "p_clase": round(float(p_mlp[idx[j], k]), 3),
                    "p_base": round(float(base[k]), 3),
                    "top_aportes": "; ".join(f"{n}={v:+.3f}" for n, v in top_l.items()),
                    "descripcion": et.loc[Xte.index[idx[j]], "description"][:300]})
    ax.barh(top_l.index[::-1], top_l.values[::-1], color=["#d1495b" if v > 0 else "#3b6ea5" for v in top_l.values[::-1]])
    ax.set_title(f"{cve}\nreal={CLASES[real_s[j]]} pred={CLASES[pred_s[j]]} | P({CLASES[k]})={p_mlp[idx[j], k]:.2f}", fontsize=8)
    ax.tick_params(axis="y", labelsize=7); ax.axvline(0, color="k", lw=0.6)
plt.suptitle("SHAP local: aporte de cada variable a la probabilidad explicada")
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig12_shap_local.png"), dpi=160); plt.close()
pd.DataFrame(locales).to_csv(os.path.join(RUTA_TAB, "shap_casos_locales.csv"), index=False)
for c in locales:
    print(c["caso"], c["cve_id"], c["real"], "->", c["predicho"], "|", c["top_aportes"][:180])

# ---------------------------------------------------------------- valor operativo: CVE sin calificar
inf = conjunto_inferencia(df)
# Lote de ejemplo para probar la pestana "Procesar lote CSV" del frontend: 300 CVE vigentes sin
# calificar (muestra aleatoria, semilla 1), solo con las columnas disponibles al publicar.
inf.sample(1500, random_state=1).head(300)[["cve_id", "published_date", "source_identifier", "cwe_id",
    "reference_count", "description"]].to_csv(os.path.join(os.path.dirname(RUTA_DATOS), "ejemplo_lote_sin_calificar.csv"), index=False)
p_inf = mlp.predict(entrada_mlp(preparar_entradas(inf)), batch_size=1024, verbose=0)
dist = pd.Series(p_inf.argmax(1)).map(dict(enumerate(CLASES))).value_counts().reindex(CLASES)
op = pd.DataFrame({"n_predichos": dist, "pct": (dist / dist.sum() * 100).round(2)})
op.loc["TOTAL"] = [dist.sum(), 100.0]
op.to_csv(os.path.join(RUTA_TAB, "inferencia_sin_calificar.csv"))
print("CVE sin calificar (sin rechazados):", len(inf)); print(op)
fig, ax = plt.subplots(figsize=(5.5, 3))
ax.bar(CLASES, op.loc[CLASES, "pct"], color=COLORES)
for i, v in enumerate(op.loc[CLASES, "pct"]):
    ax.text(i, v + 0.8, f"{v:.1f}%", ha="center")
ax.set_ylabel("% de CVE"); ax.set_title(f"Severidad estimada para {len(inf):,} CVE sin calificar".replace(",", "."))
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig13_inferencia_sin_calificar.png"), dpi=160); plt.close()
print("Evaluacion completada.")
