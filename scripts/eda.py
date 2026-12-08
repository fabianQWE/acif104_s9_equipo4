"""
eda.py - Analisis exploratorio de datos (Fase 1 del proyecto).

Genera en outputs/figuras y outputs/tablas:
  fig01_nulos_por_estado.png   mapa de nulidad por vuln_status (patron de ausencia)
  fig02_histogramas_cvss.png   histogramas de base_score, exploitability_score, impact_score
  fig03_boxplot_referencias.png diagrama de caja de reference_count (original y log)
  fig04_correlaciones.png      matriz de correlacion de Pearson de las numericas
  fig05_distribucion_clases.png distribucion de la variable objetivo
  fig06_top_cwe.png            CWE mas frecuentes y severidad
  eda_perfil.csv, eda_nulos_estado.csv, eda_clases.csv
Ejecucion: python scripts/eda.py
"""
import os
import sys
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from comun import cargar_datos, RUTA_FIG, RUTA_TAB, MAPA_OBJETIVO, CLASES

os.makedirs(RUTA_FIG, exist_ok=True)
os.makedirs(RUTA_TAB, exist_ok=True)
sns.set_theme(style="whitegrid", font_scale=0.9)
df = cargar_datos()
print(f"Dataset: {df.shape[0]} filas x {df.shape[1]} columnas")

# --- Perfil de completitud, cardinalidad y duplicados ---------------------------------
perfil = pd.DataFrame({
    "dtype": df.dtypes.astype(str),
    "unicos": df.nunique(),
    "pct_nulos": (df.isna().mean() * 100).round(2),
})
perfil.to_csv(os.path.join(RUTA_TAB, "eda_perfil.csv"))
print(perfil)
print("Filas duplicadas exactas:", df.duplicated().sum())
print("Descripciones repetidas:", df["description"].duplicated().sum())
print("CWE sin informacion (NVD-CWE-noinfo/Other):",
      df["cwe_id"].str.startswith("NVD-CWE", na=False).sum())

# --- Figura 1: patron de nulos segun estado del CVE ------------------------------------
cols_nulas = ["cwe_id", "base_score", "base_severity", "attack_vector", "user_interaction"]
nulos_estado = df.groupby("vuln_status")[cols_nulas].apply(lambda g: g.isna().mean() * 100)
nulos_estado["n_registros"] = df["vuln_status"].value_counts()
nulos_estado.round(2).to_csv(os.path.join(RUTA_TAB, "eda_nulos_estado.csv"))
fig, ax = plt.subplots(figsize=(7.5, 3.6))
sns.heatmap(nulos_estado[cols_nulas], annot=True, fmt=".0f", cmap="Blues", cbar_kws={"label": "% nulos"}, ax=ax)
ax.set_title("Porcentaje de valores faltantes por estado del CVE")
ax.set_xlabel(""); ax.set_ylabel("vuln_status")
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig01_nulos_por_estado.png"), dpi=160); plt.close()

# --- Figura 2: histogramas de las variables continuas CVSS ------------------------------
fig, axes = plt.subplots(1, 3, figsize=(10, 3))
for ax, col in zip(axes, ["base_score", "exploitability_score", "impact_score"]):
    sns.histplot(df[col].dropna(), bins=30, ax=ax, color="#3b6ea5")
    ax.set_title(col); ax.set_xlabel(""); ax.set_ylabel("frecuencia")
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig02_histogramas_cvss.png"), dpi=160); plt.close()

# --- Figura 3: valores atipicos en reference_count --------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(9, 2.8))
sns.boxplot(x=df["reference_count"], ax=axes[0], color="#e0a458")
axes[0].set_title("reference_count (original)")
sns.boxplot(x=np.log1p(df["reference_count"]), ax=axes[1], color="#7fb069")
axes[1].set_title("log(1 + reference_count)")
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig03_boxplot_referencias.png"), dpi=160); plt.close()
q = df["reference_count"].quantile([0.5, 0.75, 0.99])
print("reference_count mediana/p75/p99:", q.values, "max:", df["reference_count"].max())

# --- Figura 4: correlaciones de Pearson -------------------------------------------------
num = df[["reference_count", "base_score", "exploitability_score", "impact_score"]].copy()
num["largo_desc"] = df["description"].fillna("").str.split().str.len()
corr = num.corr()
corr.round(3).to_csv(os.path.join(RUTA_TAB, "eda_correlaciones.csv"))
fig, ax = plt.subplots(figsize=(5.5, 4.2))
sns.heatmap(corr, annot=True, fmt=".2f", cmap="RdBu_r", vmin=-1, vmax=1, ax=ax)
ax.set_title("Correlacion de Pearson")
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig04_correlaciones.png"), dpi=160); plt.close()

# --- Figura 5: distribucion de la variable objetivo (4 niveles) -------------------------
et = df.dropna(subset=["base_severity"])
y = et["base_severity"].map(MAPA_OBJETIVO).map(dict(enumerate(CLASES)))
clases = y.value_counts().reindex(CLASES)
tabla = pd.DataFrame({"n": clases, "pct": (clases / clases.sum() * 100).round(2)})
tabla.to_csv(os.path.join(RUTA_TAB, "eda_clases.csv"))
print(tabla)
fig, ax = plt.subplots(figsize=(5.5, 3))
sns.barplot(x=tabla.index, y=tabla["pct"], hue=tabla.index, legend=False, ax=ax, palette=["#7fb069", "#e0a458", "#d1495b", "#6a0d1f"])
for i, v in enumerate(tabla["pct"]):
    ax.text(i, v + 0.8, f"{v:.1f}%", ha="center")
ax.set_ylabel("% de CVE etiquetados"); ax.set_xlabel("severidad (objetivo ordinal)")
ax.set_title("Distribucion de clases (n = %d)" % len(y))
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig05_distribucion_clases.png"), dpi=160); plt.close()

# --- Figura 6: CWE mas frecuentes y su composicion de severidad -------------------------
top = et["cwe_id"].value_counts().head(12).index
ct = pd.crosstab(et.loc[et["cwe_id"].isin(top), "cwe_id"], y[et["cwe_id"].isin(top)], normalize="index")[CLASES]
ct = ct.loc[top]
ct.plot(kind="barh", stacked=True, figsize=(7.5, 4), color=["#7fb069", "#e0a458", "#d1495b", "#6a0d1f"])
plt.gca().invert_yaxis(); plt.xlabel("proporcion"); plt.ylabel("")
plt.title("Severidad por CWE (12 mas frecuentes)"); plt.legend(loc="lower right", fontsize=7)
plt.tight_layout(); plt.savefig(os.path.join(RUTA_FIG, "fig06_top_cwe.png"), dpi=160); plt.close()
print("EDA completado. Figuras en", RUTA_FIG)
