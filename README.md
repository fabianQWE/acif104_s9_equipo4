# Predicción y Priorización de Vulnerabilidades de Ciberseguridad (NIST NVD) — ACIF104

Repositorio oficial del proyecto de la asignatura **Aprendizaje de Máquinas (ACIF104)** de la Universidad Andrés Bello.

**Equipo 4:**

- Fabián Lanyon.
- Matías Rodríguez.
- Álvaro Vergara.

| Entrega | Contenido |
|---|---|
| Evaluación Sumativa 1 (Informe Fase 2, semana 6) | Dataset, validación de roles analíticos y primer prototipo. Disponible en el historial de commits. |
| **Evaluación Sumativa 2 (Informe Fase 3, semana 9)** | Corrección de fuga directa de datos, comparación de técnicas, balanceo, refinamiento, SHAP y aplicación. |
| **Mejoras complementarias de la Fase 3** | Contenedorización con Docker, despliegue integrado, pruebas de rendimiento y confiabilidad, validación temporal y experimentación con SecureBERT. |

## Descripción del Proyecto y Dataset

En el dataset analizado, correspondiente a vulnerabilidades publicadas durante 2026 en la National Vulnerability Database (NVD) del NIST, el 12,43 % de los CVE no tiene métricas CVSS v3.1.

La ausencia de una calificación oficial dificulta que los equipos SOC puedan priorizar oportunamente los parches de seguridad.

Este proyecto **estima la severidad CVSS en cuatro niveles ordinales** (LOW, MEDIUM, HIGH y CRITICAL), utilizando variables que pueden estar disponibles al momento de publicarse un CVE:

- Descripción de la vulnerabilidad.
- Identificador CWE.
- CNA que reporta la vulnerabilidad.
- Número de referencias.
- Fecha de publicación.

El dataset (`data/nist_cve_raw.csv`) contiene **85.687 filas y 14 columnas** (51,6 MB). Tiene valores faltantes reales (7,59 % en `cwe_id` y 12,43 % en las métricas CVSS v3.1) y cubre los ocho roles analíticos: continuas, discreta, nominales, ordinal, binaria, fechas, alta cardinalidad/texto libre e identificador.

Las predicciones del sistema constituyen estimaciones de apoyo a la priorización y no reemplazan las calificaciones oficiales del NIST.

## Cambios respecto de la Fase 2 (según la retroalimentación docente)

- **Corrección de fuga directa de datos.** `exploitability_score` e `impact_score` están directamente relacionados con el puntaje base y, por lo tanto, con la severidad. Se excluyen como predictores, junto con `base_score`, `attack_vector`, `user_interaction`, `vuln_status` y `last_modified_date`, debido a su relación con la calificación CVSS o a que pueden incorporar información posterior a la publicación.
- **Texto incorporado.** La descripción se procesa con TF-IDF (ML y MLP) o con tokens (CNN y Bi-LSTM).
- **Problema definido como clasificación de cuatro niveles ordinales** en todo el código y el informe. NONE, con 27 registros, se fusiona con LOW.
- **Descripciones duplicadas eliminadas** antes de particionar, para evitar que un mismo texto quede en entrenamiento y en prueba.
- **Métricas reales.** Precisión, recall, F1 macro, AUC, matriz de confusión, curvas ROC y PR, y SHAP global y local, generadas por los scripts.
- **API con SHAP local por predicción**, procesamiento por lotes y monitoreo de deriva mediante PSI.
- **Contenedorización mediante Docker y Docker Compose.** Despliegue integrado del frontend y backend en un entorno aislado.
- **Pruebas de escalabilidad.** Evaluación experimental de predicciones individuales y lotes de hasta 5.000 CVE.
- **Pruebas de confiabilidad.** Validación automatizada del comportamiento funcional del backend mediante 13 pruebas.
- **Validación temporal.** Evaluación de la capacidad de generalización del modelo MLP mediante una partición cronológica.
- **Embeddings de dominio.** Experimento piloto comparativo entre TF-IDF y SecureBERT para la clasificación de severidad.

## Resultados principales (conjunto de prueba, 10.634 CVE no vistos)

| Modelo | F1 macro | AUC | Recall CRITICAL | F1 prioridad alta |
|---|---:|---:|---:|---:|
| **MLP refinado (seleccionado)** | **0,594** | **0,860** | 0,681 | 0,800 |
| Regresión logística (respaldo) | 0,573 | 0,856 | — | 0,800 |

Estos resultados corresponden a la evaluación original mediante una partición aleatoria estratificada del 70 % para entrenamiento, 15 % para validación y 15 % para prueba.

El MLP refinado se mantiene como modelo principal del sistema, mientras que la regresión logística constituye el modelo de respaldo.

Los experimentos temporales y de embeddings descritos posteriormente son evaluaciones complementarias y no sustituyen estos resultados.

## Estructura del Repositorio

```text
data/
  nist_cve_raw.csv                  Dataset crudo
  ejemplo_lote_sin_calificar.csv    300 CVE reales para pruebas por lotes

scripts/
  aplanar_nist.py                   Extracción desde el feed JSON 2.0 del NIST
  comun.py                          Variables, partición y preprocesamiento
  eda.py                            Análisis exploratorio
  entrenar_modelos.py               K-means, ML, DL, balanceo y refinamiento
  evaluar_modelos.py                Evaluación, ROC/PR, SHAP e inferencia
  pruebas_rendimiento.py            Pruebas de latencia y escalabilidad
  validacion_temporal.py            Evaluación cronológica del MLP
  embeddings.py                     Comparación de TF-IDF y SecureBERT

app/
  backend/
    api.py                          API REST mediante FastAPI
  frontend/
    app.py                          Interfaz web mediante Streamlit

tests/
  test_backend.py                   Pruebas automatizadas de confiabilidad

notebooks/
  resultados.ipynb                  Resumen de resultados experimentales

models/                             Modelos entrenados y preprocesadores

outputs/
  figuras/                          Figuras del informe
  tablas/                           Tablas y métricas experimentales
    rendimiento_api.json           Evidencia de rendimiento
    confiabilidad_api.json          Evidencia de confiabilidad
    validacion_temporal.json        Resultados de validación temporal
    metricas_temporales.csv         Métricas temporales
    matriz_confusion_temporal.csv   Matriz de confusión temporal
    reporte_temporal_por_clase.csv  Métricas por clase
    historial_temporal.csv          Historial de entrenamiento
    comparacion_embeddings.csv      Comparación TF-IDF y SecureBERT
    confusion_embeddings_tfidf.csv  Matriz de confusión TF-IDF
    confusion_embeddings_securebert.csv
    muestra_embeddings.csv          Registros del experimento piloto
    experimento_embeddings.json     Configuración y resultados
  log_*.txt                         Registros de ejecución

Dockerfile                          Contenedor del sistema
Dockerfile.embeddings               Entorno experimental SecureBERT
docker-compose.yml                  Orquestación de servicios
.dockerignore                       Exclusiones del contexto Docker
.gitignore                          Exclusiones de Git
requirements.txt                    Dependencias de Python
informe_dataset.md                  Documentación del dataset
README.md                           Documentación general del proyecto
```

## Instrucciones de Instalación y Ejecución

### Requisitos

- Python compatible con las dependencias del proyecto.
- Git.
- CPU y memoria RAM suficiente para los modelos.
- Docker Desktop o Docker Engine con Docker Compose, para el despliegue mediante contenedores.
- Conexión a Internet para descargar dependencias y modelos preentrenados.

No se requiere GPU para ejecutar el sistema.

La implementación mediante Docker fue validada utilizando Python 3.13 sobre arquitectura ARM64 (Apple Silicon).

### 1. Clonar el repositorio

```bash
git clone https://github.com/fabianQWE/acif104_s9_equipo4.git
cd acif104_s9_equipo4
```

### 2. Instalación mediante entorno virtual

Crear el entorno virtual:

```bash
python -m venv venv
```

Activar el entorno en Windows:

```powershell
.\venv\Scripts\activate
```

Activar el entorno en Linux o macOS:

```bash
source venv/bin/activate
```

Instalar las dependencias:

```bash
pip install -r requirements.txt
```

Este procedimiento corresponde a la instalación tradicional. Si se utiliza Docker, no es necesario instalar las dependencias de Python directamente en el computador.

### 3. Reproducir el análisis y los resultados originales del informe (opcional)

Los modelos ya entrenados están disponibles en `models/`, por lo que este paso solo es necesario para reproducir los resultados originales del informe.

Ejecutar los scripts en el siguiente orden. Todos utilizan la semilla 42.

```bash
python scripts/eda.py
python scripts/entrenar_modelos.py
python scripts/evaluar_modelos.py
```

Los tiempos de ejecución dependen del hardware y las versiones de las bibliotecas utilizadas.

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

### 4. Iniciar el Backend (API REST y Monitoreo)

```bash
uvicorn app.backend.api:app --port 8000
```

Servicios disponibles:

- Documentación interactiva (Swagger UI): http://127.0.0.1:8000/docs
- Estado del backend: http://127.0.0.1:8000/salud
- Endpoint de telemetría y monitoreo: http://127.0.0.1:8000/monitor

| Endpoint | Método | Descripción |
|---|---|---|
| `/salud` | GET | Estado del servicio y modelo activo |
| `/predecir` | POST | Un CVE: severidad, probabilidades y cinco aportes SHAP locales |
| `/predecir_lote` | POST | Hasta 5.000 CVE: cola ordenada por riesgo esperado |
| `/monitor` | GET | Latencia media y p95, distribución predicha y deriva (PSI) |

Para exigir un token en los endpoints de predicción, se puede definir la variable de entorno `CVE_API_TOKEN` antes de iniciar el backend. Los clientes deben enviarlo en la cabecera `X-API-Key`.

### 5. Iniciar el Frontend Interactivo

En otra terminal, activar el entorno virtual correspondiente y ejecutar:

```bash
python -m streamlit run app/frontend/app.py
```

Interfaz web SOC: http://localhost:8501

La aplicación dispone de tres pestañas:

1. Evaluar un CVE.
2. Procesar lote CSV.
3. Monitoreo del modelo.

Para probar la carga por lotes, utilizar:

`data/ejemplo_lote_sin_calificar.csv`

## Despliegue mediante Docker

**Responsable: Álvaro Vergara.**

Como complemento de la Fase 3, se implementó la contenedorización del sistema para facilitar su despliegue, portabilidad y reproducibilidad.

El archivo `Dockerfile` incorpora:

- Imagen base Python 3.13.
- Instalación de dependencias del sistema.
- Instalación de bibliotecas de Python.
- Código fuente del frontend y backend.
- Modelos entrenados y preprocesadores.
- Usuario de ejecución sin privilegios administrativos.
- Configuración del servicio FastAPI.

El archivo `.dockerignore` excluye los archivos innecesarios para el despliegue, reduciendo el contexto de construcción.

### Construir la imagen

Desde la raíz del repositorio:

```bash
docker build -t acif104-equipo4 .
```

### Ejecutar el backend

```bash
docker run --rm \
  -p 127.0.0.1:8000:8000 \
  --name acif104-backend \
  acif104-equipo4
```

Comprobar el funcionamiento:

http://localhost:8000/salud

Respuesta obtenida durante la validación:

```json
{
  "estado": "ok",
  "modelo_activo": "MLP refinado",
  "clases": [
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
  ]
}
```

La imagen fue construida correctamente y el backend fue ejecutado utilizando los modelos originales del proyecto, sin necesidad de volver a entrenarlos.

## Despliegue integrado mediante Docker Compose

**Responsable: Álvaro Vergara.**

El archivo `docker-compose.yml` permite ejecutar simultáneamente FastAPI y Streamlit mediante una red interna.

La configuración incorpora:

- Servicio backend FastAPI.
- Servicio frontend Streamlit.
- Red interna de comunicación.
- Comprobación de disponibilidad del backend (healthcheck).
- Dependencia del frontend respecto del backend.
- Política de reinicio automático.
- Exposición de puertos únicamente en la interfaz local.

### Arquitectura de despliegue

```text
Usuario / Navegador
        |
        v
Frontend Streamlit
Puerto 8501
        |
        | Red interna Docker
        v
Backend FastAPI
Puerto 8000
        |
        v
MLP refinado / Regresión Logística
Preprocesamiento TF-IDF
Explicabilidad SHAP
Monitoreo PSI
```

### Iniciar los servicios

Antes de ejecutar Docker Compose, detener cualquier contenedor o proceso que esté utilizando los puertos 8000 y 8501.

```bash
docker compose up -d --build
```

### Verificar los servicios

```bash
docker compose ps
```

El backend debe aparecer con estado `healthy` y el frontend debe encontrarse activo.

### Consultar registros de ejecución

```bash
docker compose logs backend
docker compose logs frontend
```

### Servicios disponibles

| Servicio | Dirección |
|---|---|
| Frontend Streamlit | http://localhost:8501 |
| Backend FastAPI | http://localhost:8000 |
| Swagger | http://localhost:8000/docs |
| Estado del modelo | http://localhost:8000/salud |
| Monitoreo | http://localhost:8000/monitor |

### Detener los servicios

```bash
docker compose stop
```

### Eliminar los contenedores y la red interna

```bash
docker compose down
```

### Validación funcional

Durante las pruebas se comprobó:

- Construcción exitosa de la imagen Docker.
- Ejecución simultánea de ambos contenedores.
- Funcionamiento de la red interna.
- Carga del modelo MLP refinado.
- Comunicación entre Streamlit y FastAPI.
- Predicción individual de severidad.
- Visualización de probabilidades.
- Generación de cinco aportes SHAP locales.

En una prueba funcional mediante Streamlit se obtuvo una clasificación CRITICAL con prioridad alta y una latencia de 64,7 ms.

## Pruebas de Escalabilidad y Rendimiento

**Responsable: Álvaro Vergara.**

Se desarrolló el script `scripts/pruebas_rendimiento.py` para evaluar experimentalmente los requisitos de rendimiento del backend.

El procedimiento considera:

- Tres consultas iniciales de calentamiento.
- 30 predicciones individuales con SHAP.
- Tres repeticiones de lotes de 100 CVE.
- Tres repeticiones de lotes de 1.000 CVE.
- Tres repeticiones de lotes de 5.000 CVE.
- Medición de latencia interna de la API.
- Medición de latencia HTTP completa.
- Cálculo de promedio, mediana, mínimo, máximo y percentil 95.
- Recuperación de las métricas de monitoreo.
- Generación automática de evidencia experimental.

### Ejecutar las pruebas

Con Docker Compose activo:

```bash
python3 scripts/pruebas_rendimiento.py
```

El script utiliza la biblioteca estándar de Python y no requiere instalar dependencias adicionales en el computador.

### Resultados experimentales

| Prueba | Latencia media API | Latencia media HTTP |
|---|---:|---:|
| Predicción individual con SHAP | 37,153 ms | 39,485 ms |
| Lote de 100 CVE | 34,233 ms | 39,358 ms |
| Lote de 1.000 CVE | 103,300 ms | 131,772 ms |
| Lote de 5.000 CVE | 402,767 ms | 532,994 ms |

### Estadísticas de predicción individual

| Indicador | Latencia API |
|---|---:|
| Promedio | 37,153 ms |
| Mediana | 35,1 ms |
| Mínimo | 33,9 ms |
| Máximo | 88,7 ms |
| Percentil 95 | 39,4 ms |

### Eficiencia del procesamiento por lotes

| Cantidad de CVE | Tiempo promedio por CVE |
|---:|---:|
| 100 | 0,3423 ms |
| 1.000 | 0,1033 ms |
| 5.000 | 0,0806 ms |

La disminución del tiempo promedio por vulnerabilidad muestra que el procesamiento vectorizado permite aprovechar de mejor manera los recursos computacionales al aumentar el tamaño del lote.

### Cumplimiento de requisitos de rendimiento

| Requisito | Resultado |
|---|---|
| Predicción individual inferior a 300 ms | Cumple en las 30 consultas realizadas |
| Procesamiento de 5.000 CVE en menos de 10 segundos | Cumple en las tres repeticiones |
| Generación de cinco aportes SHAP individuales | Cumple |
| Procesamiento completo de los lotes | Cumple |
| Registro de evidencia experimental | Cumple |

### Entorno experimental

Las pruebas fueron ejecutadas en un Mac Mini con arquitectura ARM64 (Apple Silicon), utilizando Docker Desktop.

Los resultados corresponden al entorno local evaluado y no constituyen una garantía de rendimiento bajo cargas concurrentes o en otros equipos.

El procesamiento por lotes no incluye SHAP individual para cada vulnerabilidad.

El monitoreo PSI obtenido durante estas pruebas corresponde a las consultas acumuladas, incluyendo las repeticiones experimentales.

### Evidencia experimental

- [`rendimiento_api.json`](outputs/tablas/rendimiento_api.json)

## Pruebas Automatizadas de Confiabilidad

**Responsable: Álvaro Vergara.**

Se desarrolló el archivo `tests/test_backend.py` utilizando el framework unittest de Python.

El objetivo es verificar el comportamiento funcional del backend ante solicitudes válidas, entradas incorrectas y diferentes condiciones de procesamiento.

### Ejecutar las pruebas

Con Docker Compose activo:

```bash
python3 tests/test_backend.py
```

### Casos de prueba

| N.º | Prueba | Resultado |
|---:|---|---|
| 1 | Disponibilidad del backend | Aprobada |
| 2 | Modelo MLP refinado activo | Aprobada |
| 3 | Predicción individual | Aprobada |
| 4 | Consistencia de probabilidades | Aprobada |
| 5 | Explicabilidad SHAP local | Aprobada |
| 6 | Categorías CWE y CNA desconocidas | Aprobada |
| 7 | Identificador CVE inválido | Aprobada |
| 8 | Descripción inválida | Aprobada |
| 9 | Número negativo de referencias | Aprobada |
| 10 | Procesamiento y ordenamiento de lotes | Aprobada |
| 11 | Rechazo de lotes vacíos | Aprobada |
| 12 | Rechazo de lotes superiores a 5.000 CVE | Aprobada |
| 13 | Funcionamiento del monitoreo | Aprobada |

### Resultados obtenidos

| Indicador | Resultado |
|---|---:|
| Pruebas ejecutadas | 13 |
| Pruebas aprobadas | 13 |
| Fallos | 0 |
| Errores | 0 |
| Tasa de aprobación | 100 % |
| Tiempo de ejecución | 0,435 s |

Las pruebas corresponden a casos funcionales sintéticos y permiten verificar aspectos relacionados con la validación de entradas, consistencia de las predicciones, explicabilidad, procesamiento por lotes y monitoreo.

No incluyen pruebas de recuperación ante caídas, activación del modelo de respaldo ni una evaluación integral de seguridad.

### Evidencia experimental

- [`confiabilidad_api.json`](outputs/tablas/confiabilidad_api.json)

## Validación Temporal del Modelo MLP

**Responsable: Álvaro Vergara.**

La evaluación original utiliza una partición aleatoria estratificada. Como mejora complementaria, se incorporó una partición cronológica para evaluar la capacidad de generalización del modelo frente a vulnerabilidades publicadas en periodos posteriores.

### Partición temporal

| Conjunto | Periodo |
|---|---|
| Entrenamiento | Enero a julio de 2026 |
| Validación | Agosto de 2026 |
| Prueba | Septiembre a noviembre de 2026 |

Las descripciones duplicadas se eliminan antes de particionar, conservando el primer registro etiquetado en orden cronológico.

El vectorizador TF-IDF y el preprocesamiento tabular se ajustan exclusivamente con el conjunto de entrenamiento.

### Arquitectura implementada

Se conserva la configuración del MLP refinado:

| Componente | Configuración |
|---|---|
| Representación textual | TF-IDF de hasta 5.000 términos |
| Variables adicionales | Metadatos tabulares |
| Primera capa oculta | 256 neuronas |
| Segunda capa oculta | 128 neuronas |
| Tercera capa oculta | 64 neuronas |
| Activación | ReLU |
| Normalización | Batch Normalization |
| Regularización | Dropout 0,3 / 0,3 / 0,2 |
| Optimizador | AdamW |
| Learning rate inicial | 0,001 |
| Salida | Softmax de cuatro clases |
| Balanceo | Ponderación de clases |
| Épocas máximas | 20 |
| Batch size | 256 |
| Semilla | 42 |

Se utiliza EarlyStopping y ReduceLROnPlateau para controlar el sobreajuste y ajustar la tasa de aprendizaje.

### Reproducir el experimento

Construir previamente la imagen principal si todavía no existe:

```bash
docker build -t acif104-equipo4 .
```

Detener los servicios para liberar recursos:

```bash
docker compose stop
```

En macOS o Linux ejecutar:

```bash
docker run --rm \
  -v "$PWD:/workspace" \
  -w /workspace \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e MPLCONFIGDIR=/tmp/matplotlib \
  acif104-equipo4:latest \
  python scripts/validacion_temporal.py
```

### Resultados experimentales

| Métrica | Prueba aleatoria original | Validación temporal | Prueba temporal |
|---|---:|---:|---:|
| Accuracy | 0,6540 | 0,5893 | 0,5726 |
| Precisión macro | 0,5823 | 0,6067 | 0,5940 |
| Recall macro | 0,6174 | 0,4638 | 0,4472 |
| F1 macro | 0,5940 | 0,4731 | 0,4430 |
| AUC OvR macro | 0,8603 | 0,7993 | 0,7844 |
| Recall CRITICAL | 0,6810 | 0,5241 | 0,4831 |
| F1 prioridad alta | 0,8005 | 0,8060 | 0,7556 |

### Convergencia del entrenamiento

| Indicador | Resultado |
|---|---:|
| Épocas máximas | 20 |
| Épocas ejecutadas | 7 |
| Mejor época según pérdida de validación | 4 |
| Tiempo de entrenamiento | 8,181 s |

### Matriz de confusión temporal

Las filas representan las clases reales y las columnas las clases predichas.

| Clase real / predicha | LOW | MEDIUM | HIGH | CRITICAL |
|---|---:|---:|---:|---:|
| LOW | 104 | 790 | 371 | 39 |
| MEDIUM | 24 | 6.042 | 4.393 | 680 |
| HIGH | 5 | 1.846 | 7.500 | 1.620 |
| CRITICAL | 0 | 172 | 1.202 | 1.284 |

### Análisis de los resultados

La evaluación temporal presenta una disminución relativa del F1 macro de aproximadamente 25,4 %, desde 0,5940 hasta 0,4430.

Los resultados sugieren que la clasificación de vulnerabilidades publicadas en periodos posteriores constituye un escenario más exigente que la evaluación mediante partición aleatoria.

De las 2.658 vulnerabilidades CRITICAL presentes en el conjunto de prueba temporal, 1.284 fueron correctamente clasificadas como CRITICAL y 1.202 fueron clasificadas como HIGH.

Por lo tanto, aproximadamente el 93,5 % de las vulnerabilidades realmente críticas permaneció dentro del grupo de prioridad alta.

La comparación entre particiones es orientativa, debido a que los conjuntos experimentales presentan tamaños y composiciones diferentes.

La evaluación es retrospectiva y utiliza un dataset estático, por lo que no garantiza la disponibilidad histórica de las etiquetas y los metadatos en cada fecha de publicación.

Este experimento no reemplaza los modelos originales utilizados por el backend.

### Evidencia experimental

- [`validacion_temporal.json`](outputs/tablas/validacion_temporal.json)
- [`metricas_temporales.csv`](outputs/tablas/metricas_temporales.csv)
- [`matriz_confusion_temporal.csv`](outputs/tablas/matriz_confusion_temporal.csv)
- [`reporte_temporal_por_clase.csv`](outputs/tablas/reporte_temporal_por_clase.csv)
- [`historial_temporal.csv`](outputs/tablas/historial_temporal.csv)

## Incorporación de Embeddings de Dominio mediante SecureBERT

**Responsable: Álvaro Vergara.**

Se desarrolló un experimento piloto utilizando SecureBERT, un modelo de lenguaje preentrenado en textos especializados de ciberseguridad.

El objetivo es analizar si las representaciones semánticas de dominio pueden mejorar la clasificación de severidad respecto de una representación estadística mediante TF-IDF.

Modelo utilizado:

[SecureBERT — Hugging Face](https://huggingface.co/ehsanaghaei/SecureBERT)

### Diseño experimental

Para aislar el efecto de la representación textual, ambos enfoques utilizan:

- Los mismos registros.
- La misma partición temporal.
- Regresión logística como clasificador.
- Ponderación de clases.
- Semilla 42.
- Las cuatro clases de severidad.
- Exclusivamente el texto de la descripción.

### Distribución de la muestra

| Conjunto | Periodo | Registros |
|---|---|---:|
| Entrenamiento | Enero a julio de 2026 | 2.000 |
| Validación | Agosto de 2026 | 500 |
| Prueba | Septiembre a noviembre de 2026 | 500 |
| **Total** | | **3.000** |

### Configuración de SecureBERT

| Parámetro | Configuración |
|---|---|
| Modelo preentrenado | `ehsanaghaei/SecureBERT` |
| Dimensión de embeddings | 768 |
| Longitud máxima | 128 tokens |
| Tamaño de lote | 32 |
| Representación | Mean pooling |
| Normalización | L2 |
| Encoder | Congelado |
| Clasificador | Regresión logística |
| Dispositivo | CPU |
| Entorno | Docker independiente |

Para evitar conflictos entre TensorFlow y PyTorch, se implementó un entorno experimental independiente mediante el archivo `Dockerfile.embeddings`.

### Construir la imagen experimental

```bash
docker build -f Dockerfile.embeddings \
  -t acif104-embeddings .
```

### Crear una carpeta externa para los modelos descargados

```bash
mkdir -p "$HOME/.cache/acif104-hf"
```

### Ejecutar el experimento

En macOS o Linux:

```bash
docker run --rm \
  -v "$PWD:/workspace" \
  -v "$HOME/.cache/acif104-hf:/hf-cache" \
  -w /workspace \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  acif104-embeddings
```

La primera ejecución requiere acceso a Internet para descargar los pesos del modelo preentrenado.

La revisión exacta de SecureBERT queda registrada en `experimento_embeddings.json`.

Para reproducir una revisión específica, se puede agregar al comando anterior, antes del nombre de la imagen:

```bash
-e SECUREBERT_REVISION="IDENTIFICADOR_DE_REVISION"
```

El identificador debe obtenerse del archivo de evidencia experimental.

### Resultados en validación

| Métrica | TF-IDF | SecureBERT |
|---|---:|---:|
| Accuracy | 0,5000 | 0,3540 |
| Precisión macro | 0,3931 | 0,3387 |
| Recall macro | 0,3926 | 0,3669 |
| F1 macro | 0,3922 | 0,3069 |
| AUC OvR macro | 0,6955 | 0,6585 |
| Recall CRITICAL | 0,2895 | 0,3553 |
| F1 prioridad alta | 0,7563 | 0,7288 |

### Resultados en prueba

| Métrica | TF-IDF | SecureBERT |
|---|---:|---:|
| Accuracy | **0,4940** | 0,4020 |
| Precisión macro | 0,3671 | **0,3810** |
| Recall macro | 0,3697 | **0,4338** |
| F1 macro | **0,3672** | 0,3514 |
| AUC OvR macro | **0,6994** | 0,6803 |
| Recall CRITICAL | 0,2745 | **0,4314** |
| F1 prioridad alta | **0,6894** | 0,6854 |

### Análisis de los resultados

SecureBERT incrementó el recall de la clase CRITICAL desde 27,45 % hasta 43,14 %, equivalente a una mejora de aproximadamente 15,69 puntos porcentuales.

Esto representa un incremento relativo del 57,1 % en la detección de vulnerabilidades críticas dentro de la muestra evaluada.

Sin embargo, TF-IDF obtuvo mejores resultados en exactitud, F1 macro y AUC.

Por lo tanto, los resultados del experimento piloto no justifican sustituir el MLP refinado utilizado actualmente por el backend.

SecureBERT constituye una alternativa que puede explorarse mediante una muestra de mayor tamaño, ajuste fino del encoder y optimización de hiperparámetros.

### Limitaciones del experimento

- Muestra experimental reducida de 3.000 CVE.
- Encoder congelado, sin fine-tuning.
- Uso exclusivo de las descripciones.
- Truncamiento a 128 tokens en SecureBERT.
- Posibles atajos asociados a información CVSS presente en el texto.
- Evaluación temporal retrospectiva.
- Ausencia de búsqueda exhaustiva de hiperparámetros.

Los resultados son comparables entre los dos enfoques de este experimento, pero no directamente con los obtenidos mediante el dataset completo y otras arquitecturas.

### Evidencia experimental

- [`comparacion_embeddings.csv`](outputs/tablas/comparacion_embeddings.csv)
- [`confusion_embeddings_tfidf.csv`](outputs/tablas/confusion_embeddings_tfidf.csv)
- [`confusion_embeddings_securebert.csv`](outputs/tablas/confusion_embeddings_securebert.csv)
- [`muestra_embeddings.csv`](outputs/tablas/muestra_embeddings.csv)
- [`experimento_embeddings.json`](outputs/tablas/experimento_embeddings.json)

## Resumen de las Evaluaciones Experimentales

| Experimento | Modelo | F1 macro en prueba | Alcance |
|---|---|---:|---|
| Evaluación original | MLP refinado | 0,5940 | Partición aleatoria |
| Evaluación original | Regresión logística | 0,5732 | Partición aleatoria |
| Validación temporal | MLP refinado | 0,4430 | Partición cronológica |
| Experimento piloto | TF-IDF + regresión logística | 0,3672 | Muestra temporal |
| Experimento piloto | SecureBERT + regresión logística | 0,3514 | Muestra temporal |

Los resultados deben interpretarse considerando las diferencias en los tamaños de muestra, las representaciones textuales, las arquitecturas y los protocolos experimentales.

## Resumen de Aportes Complementarios

Las siguientes actividades fueron desarrolladas y ejecutadas por Álvaro Vergara como complemento de la Fase 3.

| Actividad | Archivo principal | Estado |
|---|---|---|
| Contenedorización | `Dockerfile` | Implementado y validado |
| Optimización del contexto Docker | `.dockerignore` | Implementado |
| Despliegue integrado | `docker-compose.yml` | Implementado y validado |
| Escalabilidad y rendimiento | `scripts/pruebas_rendimiento.py` | Ejecutado con evidencia experimental |
| Confiabilidad del backend | `tests/test_backend.py` | 13 pruebas aprobadas |
| Validación temporal | `scripts/validacion_temporal.py` | Ejecutada con resultados experimentales |
| Embeddings de dominio | `scripts/embeddings.py` | Experimento piloto ejecutado |
| Entorno experimental | `Dockerfile.embeddings` | Implementado y validado |
| Documentación técnica | `README.md` | Actualizada |

Estas implementaciones complementan el desarrollo original del equipo, aportando reproducibilidad, portabilidad, confiabilidad, escalabilidad y mecanismos adicionales de evaluación de la capacidad de generalización.

## Cierre de Fase 4 (Semana 12): Ablación de Atajos, Seguridad/Respaldo y Despliegue

Como consolidación final del proyecto para la Evaluación Sumativa 3, se incorporaron las siguientes mejoras y verificaciones sobre el repositorio:

### 1. Corrección de despliegue en Docker Compose
Se corrigió el comando de inicio del servicio `frontend` en `docker-compose.yml` (`app/frontend/app.py`) y se validó la configuración completa mediante `docker compose config`.

### 2. Pruebas automatizadas de seguridad (RNF-04) y conmutación a respaldo (RNF-05)
El script `tests/test_seguridad_respaldo.py` levanta instancias HTTP locales temporales del backend y verifica **10/10 pruebas aprobadas** (23/23 sumando `tests/test_backend.py`):
- Autenticación con `CVE_API_TOKEN` / cabecera `X-API-Key` (rechazo HTTP 401 sin token o con token inválido y aceptación HTTP 200 con token válido en `/predecir` y `/predecir_lote`).
- Sanitización de caracteres de control no imprimibles en `description`.
- Conmutación automática a `Regresion Logistica` con explicación lineal ante indisponibilidad del modelo MLP/Keras.

Evidencia: [`outputs/tablas/seguridad_respaldo_api.json`](outputs/tablas/seguridad_respaldo_api.json)

```bash
python tests/test_seguridad_respaldo.py
```

## Limitaciones y Trabajo Futuro

A pesar de las mejoras implementadas, se identifican las siguientes oportunidades de desarrollo:

- Ampliar la evaluación temporal utilizando diferentes ventanas de entrenamiento y prueba.
- Verificar la disponibilidad histórica de los metadatos utilizados como predictores.
- Evaluar el efecto de eliminar posibles referencias explícitas a puntajes CVSS en las descripciones.
- Implementar fine-tuning de SecureBERT sobre un conjunto de entrenamiento de mayor tamaño.
- Optimizar los hiperparámetros del modelo.
- Incorporar pruebas de concurrencia y carga sostenida.
- Evaluar la recuperación ante fallos y activación del modelo de respaldo.
- Incorporar mecanismos de integración continua.
- Fijar las versiones de las dependencias del entorno principal.
- Desplegar el sistema en un entorno de producción con controles de seguridad adicionales.
- Automatizar la actualización periódica del dataset y el monitoreo de deriva.

## Regenerar el CSV desde el NIST (opcional)

Descargar `nvdcve-2.0-2026.json.gz` desde:

https://nvd.nist.gov/vuln/data-feeds

Dejar el archivo en la raíz del repositorio y ejecutar:

```bash
python scripts/aplanar_nist.py
```

## Fuentes y Herramientas

- National Vulnerability Database (NIST): https://nvd.nist.gov/
- Common Vulnerability Scoring System (CVSS): https://www.first.org/cvss/
- Scikit-learn: https://scikit-learn.org/
- TensorFlow: https://www.tensorflow.org/
- Keras: https://keras.io/
- SHAP: https://shap.readthedocs.io/
- FastAPI: https://fastapi.tiangolo.com/
- Streamlit: https://streamlit.io/
- Docker: https://docs.docker.com/
- PyTorch: https://pytorch.org/
- Hugging Face Transformers: https://huggingface.co/docs/transformers/
- SecureBERT: https://huggingface.co/ehsanaghaei/SecureBERT

