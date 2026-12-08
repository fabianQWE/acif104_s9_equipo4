"""
comun.py - Funciones compartidas por el EDA, el entrenamiento y la aplicacion.

Decision central del proyecto (Fase 3):
  El modelo solo usa informacion que existe en el momento en que se PUBLICA un CVE,
  porque el objetivo es priorizar vulnerabilidades que aun no tienen calificacion CVSS.
  Por eso se EXCLUYEN como predictores:
    - base_score, exploitability_score, impact_score  (definen la severidad -> fuga de datos)
    - attack_vector, user_interaction                  (sub-metricas CVSS, ausentes al publicar)
    - vuln_status y last_modified_date                 (cambian cuando el NIST analiza el CVE)
  Predictores permitidos: description (texto), cwe_id, source_identifier,
  reference_count y published_date.
"""
import os
import numpy as np
import pandas as pd

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUTA_DATOS = os.path.join(RAIZ, "data", "nist_cve_raw.csv")
RUTA_MODELOS = os.path.join(RAIZ, "models")
RUTA_FIG = os.path.join(RAIZ, "outputs", "figuras")
RUTA_TAB = os.path.join(RAIZ, "outputs", "tablas")
SEMILLA = 42

# Variable objetivo ordinal de 4 niveles. NONE (27 registros, 0,04 %) se fusiona con LOW
# porque es imposible aprender o evaluar una clase con ~4 ejemplos en el conjunto de prueba.
CLASES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
MAPA_OBJETIVO = {"NONE": 0, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

COLUMNAS_ENTRADA = ["description", "cwe_id", "source_identifier",
                    "reference_count", "published_date"]


def cargar_datos(ruta=RUTA_DATOS):
    """Lee el CSV crudo generado por aplanar_nist.py."""
    return pd.read_csv(ruta)


def limpiar_cwe(serie):
    """Agrupa los valores sin informacion real de debilidad en una sola categoria."""
    s = serie.fillna("SIN_CWE").astype(str)
    return s.replace({"NVD-CWE-noinfo": "SIN_CWE", "NVD-CWE-Other": "CWE_OTRA"})


def preparar_entradas(df):
    """Construye las variables predictoras a partir de las columnas disponibles al publicar.

    Devuelve un DataFrame con:
      texto        -> descripcion en ingles (se vectoriza despues con TF-IDF o tokens)
      cwe          -> categoria de debilidad limpia (alta cardinalidad)
      fuente       -> CNA que reporta el CVE (alta cardinalidad)
      log_refs     -> log(1 + reference_count), corrige la asimetria positiva
      mes, dia_sem -> componentes de calendario de published_date
      largo_desc   -> numero de palabras de la descripcion
    """
    fecha = pd.to_datetime(df["published_date"], errors="coerce", utc=True)
    texto = df["description"].fillna("").astype(str)
    return pd.DataFrame({
        "texto": texto,
        "cwe": limpiar_cwe(df["cwe_id"]),
        "fuente": df["source_identifier"].fillna("DESCONOCIDA").astype(str),
        "log_refs": np.log1p(df["reference_count"].fillna(0).clip(lower=0)),
        "mes": fecha.dt.month.fillna(1).astype(int),
        "dia_sem": fecha.dt.dayofweek.fillna(0).astype(int),
        "largo_desc": np.log1p(texto.str.split().str.len()),
    }, index=df.index)


def construir_tabular(top_cwe=40, top_fuente=30):
    """ColumnTransformer para la parte tabular (sin texto).

    - Alta cardinalidad: se conservan las categorias mas frecuentes (aprendidas SOLO en
      entrenamiento) y el resto se agrupa como 'infrequent'; handle_unknown='infrequent_if_exist'
      permite recibir CWE o CNA nuevos en produccion sin errores (requisito RNF-05).
    - Numericas: estandarizacion (media 0, desviacion 1).
    """
    from sklearn.compose import ColumnTransformer
    from sklearn.preprocessing import OneHotEncoder, StandardScaler
    return ColumnTransformer([
        ("cwe", OneHotEncoder(max_categories=top_cwe, handle_unknown="infrequent_if_exist"), ["cwe"]),
        ("fuente", OneHotEncoder(max_categories=top_fuente, handle_unknown="infrequent_if_exist"), ["fuente"]),
        ("num", StandardScaler(), ["log_refs", "largo_desc", "mes", "dia_sem"]),
    ])


def construir_tfidf(max_features=20000):
    """Vectorizador TF-IDF de unigramas y bigramas para la descripcion."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    return TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9,
                           max_features=max_features, sublinear_tf=True,
                           strip_accents="unicode", lowercase=True)


def particionar(df):
    """Separa el conjunto etiquetado y lo divide en 70/15/15 estratificado.

    1. Solo filas con base_severity (las 10.648 sin calificar se reservan para inferencia).
    2. Se eliminan descripciones duplicadas: si un mismo texto quedara en entrenamiento
       y en prueba, el TF-IDF inflaria las metricas (contaminacion entre conjuntos).
    3. Particion estratificada por la clase objetivo con semilla fija (reproducible).
    """
    from sklearn.model_selection import train_test_split
    et = df.dropna(subset=["base_severity"]).drop_duplicates("description").copy()
    y = et["base_severity"].map(MAPA_OBJETIVO).astype(int)
    tr, tmp = train_test_split(et.index, test_size=0.30, stratify=y, random_state=SEMILLA)
    va, te = train_test_split(tmp, test_size=0.50, stratify=y.loc[tmp], random_state=SEMILLA)
    return et, y, tr, va, te


def conjunto_inferencia(df):
    """CVE sin calificacion CVSS, excluyendo los rechazados (no son vulnerabilidades vigentes)."""
    sin = df[df["base_severity"].isna()]
    return sin[sin["vuln_status"] != "Rejected"].copy()
