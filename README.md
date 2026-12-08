# Predicción y Priorización de Vulnerabilidades de Ciberseguridad (NIST NVD) — ACIF104

Repositorio oficial del proyecto de la asignatura **Aprendizaje de Máquinas (ACIF104)** de la Universidad Andrés Bello. Equipo 4: Fabián Lanyon, Matías Rodríguez y Álvaro Vergara.

| Entrega | Contenido |
|---|---|
| Evaluación Sumativa 1 (Informe Fase 2, semana 6) | Dataset, validación de roles analíticos y primer prototipo. Disponible en el historial de commits. |
| **Evaluación Sumativa 2 (Informe Fase 3, semana 9)** | **Versión actual:** modelo sin fuga de datos, comparación de técnicas, balanceo, refinamiento, SHAP y aplicación. |

## Descripción del Proyecto y Dataset

En 2026, el 12,43 % de los CVE publicados en la National Vulnerability Database (NVD) del NIST no tiene métricas CVSS v3.1. Sin una calificación, el SOC no puede priorizar los parches de esas vulnerabilidades. Este proyecto **estima la severidad CVSS en 4 niveles ordinales** (LOW, MEDIUM, HIGH y CRITICAL) usando **solo la información disponible cuando se publica un CVE**: la descripción, el CWE, la CNA que lo reporta, el número de referencias y la fecha de publicación.

El dataset (`data/nist_cve_raw.csv`) contiene **85.687 filas y 14 columnas** (51,6 MB). Tiene valores faltantes reales (7,59 % en `cwe_id` y 12,43 % en las métricas CVSS v3.1) y cubre los 8 roles analíticos: continuas, discreta, nominales, ordinal, binaria, fechas, alta cardinalidad/texto libre e identificador.

## Cambios respecto de la Fase 2 (según la retroalimentación docente)

- **Fuga de datos corregida.** `exploitability_score` e `impact_score` determinan el puntaje base y, por lo tanto, la severidad. Con ellos como entrada, cualquier modelo obtenía un AUC de aproximadamente 1,0. En esta versión se excluyen además `base_score`, `attack_vector`, `user_interaction`, `vuln_status` y `last_modified_date`, porque ninguno existe en los CVE sin calificar.
- **Texto incorporado.** La descripción se procesa con TF-IDF (ML y MLP) o con tokens (CNN y Bi-LSTM).
- **Problema definido como clasificación ordinal de 4 niveles** en todo el código y el informe. NONE, con 27 registros, se fusiona con LOW.
- **Descripciones duplicadas eliminadas** antes de particionar, para que un mismo texto no quede en entrenamiento y en prueba.
- **Métricas reales:** precisión, recall, F1 macro, AUC, matriz de confusión, curvas ROC y PR, y SHAP global y local, todas generadas por los scripts.
- **API con SHAP local por predicción**, procesamiento por lotes y monitoreo de deriva (PSI).

## Resultados principales (conjunto de prueba, 10.634 CVE no vistos)

| Modelo | F1 macro | AUC | Recall CRITICAL | F1 prioridad alta |
|---|---|---|---|---|
| **MLP refinado (seleccionado)** | **0,594** | **0,860** | 0,681 | 0,800 |
| Regresión logística (respaldo) | 0,573 | 0,856 | — | 0,800 |

## Estructura del Repositorio

```
data/
  nist_cve_raw.csv                 Dataset crudo (validado con el script de la asignatura)
  ejemplo_lote_sin_calificar.csv   300 CVE reales sin calificar para probar la carga por lotes
scripts/
  aplanar_nist.py                  Extracción desde el feed JSON 2.0 del NIST sin alterar los nulos
  comun.py                         Variables de entrada, partición y preprocesamiento compartidos
  eda.py                           Análisis exploratorio (figuras 1-6)
  entrenar_modelos.py              K-means, 3 ML, 3 DL, 3 técnicas de balanceo y refinamiento del MLP
  evaluar_modelos.py               Prueba con datos no vistos, ROC/PR, SHAP e inferencia
app/
  backend/api.py                   API REST (FastAPI): predicción, lotes, SHAP y monitoreo
  frontend/app.py                  Interfaz web (Streamlit) para analistas SOC
notebooks/
  resultados.ipynb                 Resumen ejecutado de todas las tablas y figuras
models/                            Modelos entrenados (MLP .keras, regresión logística, preprocesadores)
outputs/
  figuras/                         Figuras del informe
  tablas/                          Tablas del informe (CSV)
  log_*.txt                        Salida completa de cada ejecución
```

## Instrucciones de Instalación y Ejecución

Requisitos: Python 3.10 o superior, unos 4 GB de RAM y CPU. No se necesita GPU.

### 1. Clonar el repositorio y crear el entorno virtual

```
git clone https://github.com/fabianQWE/acif104_s9_equipo4.git
cd acif104_s9_equipo4
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
```

En Linux o Mac, activa el entorno con `source venv/bin/activate`.

### 2. Reproducir el análisis y los resultados del informe (opcional)

Los modelos ya entrenados están en `models/`, así que este paso solo es necesario para reproducir los resultados. Ejecuta los scripts en este orden; todos usan la semilla 42.

```
python scripts/eda.py                 # ~1 min   -> figuras y tablas del análisis exploratorio
python scripts/entrenar_modelos.py    # ~25 min  -> comparación, balanceo, refinamiento y modelos
python scripts/evaluar_modelos.py     # ~3 min   -> métricas de prueba, ROC/PR, SHAP e inferencia
```

Cada tabla del informe corresponde a un archivo de `outputs/tablas/`:

| Informe | Archivo |
|---|---|
| Perfil de variables y nulos | `eda_perfil.csv`, `eda_nulos_estado.csv` |
| Partición 70/15/15 | `particion.csv` |
| Técnica no supervisada (K-means) | `kmeans.csv` |
| Comparación de 3 ML y 3 DL (validación) | `comparacion_modelos_val.csv` |
| Técnicas de balanceo | `balanceo_val.csv` |
| Refinamiento de la arquitectura | `refinamiento_mlp.csv` |
| Resultados en prueba | `test_global.csv`, `test_por_clase_mlp.csv`, `test_matriz_confusion.csv` |
| SHAP global y local | `shap_global_top40.csv`, `shap_casos_locales.csv` |
| CVE sin calificar | `inferencia_sin_calificar.csv` |

### 3. Iniciar el Backend (API REST y Monitoreo)

```
uvicorn app.backend.api:app --port 8000
```

* Documentación interactiva (Swagger UI): http://127.0.0.1:8000/docs
* Endpoint de telemetría y monitoreo: http://127.0.0.1:8000/monitor

| Endpoint | Método | Descripción |
|---|---|---|
| `/salud` | GET | Estado del servicio y modelo activo |
| `/predecir` | POST | Un CVE: severidad, probabilidades y 5 aportes SHAP locales |
| `/predecir_lote` | POST | Hasta 5.000 CVE: cola ordenada por riesgo esperado |
| `/monitor` | GET | Latencia media y p95, distribución predicha y deriva (PSI) |

Para exigir un token, define la variable de entorno `CVE_API_TOKEN` antes de iniciar. Los clientes deben enviarlo en la cabecera `X-API-Key`.

### 4. Iniciar el Frontend Interactivo (en otra terminal)

```
cd acif104_s9_equipo4
.\venv\Scripts\activate
python -m streamlit run app/frontend/app.py
```

* Interfaz web SOC: http://localhost:8501 (pestañas: Evaluar un CVE · Procesar lote CSV · Monitoreo del modelo)
* Para probar la carga por lotes, usa `data/ejemplo_lote_sin_calificar.csv`.

## Regenerar el CSV desde el NIST (opcional)

Descarga `nvdcve-2.0-2026.json.gz` desde https://nvd.nist.gov/vuln/data-feeds, déjalo en la raíz del repositorio y ejecuta `python scripts/aplanar_nist.py`.
