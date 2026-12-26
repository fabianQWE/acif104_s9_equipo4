"""
app.py - Frontend (Streamlit) para analistas SOC.

Pestanas
  1. Evaluar un CVE: formulario con los campos disponibles al publicar + semaforo + explicacion SHAP.
  2. Procesar lote:  carga un CSV (columnas: cve_id, description, cwe_id, source_identifier,
                     reference_count, published_date) y descarga la cola priorizada.
  3. Monitoreo:      latencias, distribucion de predicciones y alerta de deriva (PSI).
Ejecucion (con el backend activo):  streamlit run app/frontend/app.py
"""
import os
import pandas as pd
import requests
import streamlit as st

API = os.environ.get("CVE_API_URL", "http://127.0.0.1:8000")
CABECERAS = {"X-API-Key": os.environ["CVE_API_TOKEN"]} if os.environ.get("CVE_API_TOKEN") else {}
SEMAFORO = {"LOW": "🟢 LOW", "MEDIUM": "🟡 MEDIUM", "HIGH": "🟠 HIGH", "CRITICAL": "🔴 CRITICAL"}
COLUMNAS = ["cve_id", "description", "cwe_id", "source_identifier", "reference_count", "published_date"]

st.set_page_config(page_title="Priorizacion de CVE - ACIF104", layout="wide")
st.title("Priorización de vulnerabilidades sin calificación CVSS")
st.caption("El modelo usa solo información disponible al publicar el CVE: descripción, CWE, CNA, referencias y fecha.")

tab1, tab2, tab3 = st.tabs(["Evaluar un CVE", "Procesar lote CSV", "Monitoreo del modelo"])

with tab1:
    c1, c2 = st.columns([3, 2])
    with c1:
        desc = st.text_area("Descripción del CVE (inglés)", height=150,
                            value="A SQL injection vulnerability in the login form of Example CMS 3.2 "
                                  "allows unauthenticated remote attackers to execute arbitrary SQL commands "
                                  "via the username parameter.")
        a, b, c = st.columns(3)
        cwe = a.text_input("CWE", "CWE-89")
        fuente = b.text_input("CNA (source_identifier)", "cve@mitre.org")
        refs = c.number_input("N.º de referencias", 0, 1000, 3)
        cve_id = st.text_input("Identificador (opcional)", "CVE-2026-00001")
        evaluar = st.button("Evaluar", type="primary")
    if evaluar:
        try:
            r = requests.post(f"{API}/predecir", headers=CABECERAS, timeout=30, json={
                "cve_id": cve_id or None, "description": desc, "cwe_id": cwe or None,
                "source_identifier": fuente or None, "reference_count": int(refs)})
            r.raise_for_status(); res = r.json()
            with c2:
                st.metric("Severidad estimada", SEMAFORO[res["severidad_estimada"]],
                          "Prioridad alta" if res["prioridad_alta"] else "Prioridad normal")
                st.bar_chart(pd.Series({f"{i+1}. {k}": v for i, (k, v) in enumerate(res["probabilidades"].items())}), height=180)
                st.write("**Por qué** (aportes SHAP a la clase predicha; positivo = la eleva):")
                st.dataframe(pd.DataFrame(res["explicacion_top5"]), hide_index=True)
                st.caption(f"Modelo: {res['modelo']} · latencia {res['latencia_ms']} ms")
        except Exception as e:
            st.error(f"No se pudo consultar el backend: {e}")

with tab2:
    archivo = st.file_uploader("CSV con CVE sin calificar", type="csv")
    if archivo is not None:
        try:
            df = pd.read_csv(archivo)
            faltan = [c for c in ["description"] if c not in df.columns]

            if faltan:
                st.error("El CSV debe tener al menos la columna 'description'.")
            elif df.empty:
                st.error("El CSV no contiene registros para procesar.")
            else:
                df = df[[c for c in COLUMNAS if c in df.columns]].copy()
                if "reference_count" not in df.columns:
                    df["reference_count"] = 0
                df["reference_count"] = df["reference_count"].fillna(0).astype(int)

                registros = df.astype(object).where(df.notna(), None).to_dict("records")
                resultados = []
                latencia_total = 0
                tamano_lote = 5000

                with st.spinner("Procesando CVE por lotes..."):
                    for inicio in range(0, len(registros), tamano_lote):
                        lote = registros[inicio:inicio + tamano_lote]
                        r = requests.post(
                            f"{API}/predecir_lote",
                            headers=CABECERAS,
                            json={"cves": lote},
                            timeout=120
                        )
                        if not r.ok:
                            raise ValueError(
                                f"Error en el lote {inicio // tamano_lote + 1}: "
                                f"{r.status_code} - {r.text}"
                            )

                        respuesta = r.json()
                        if len(respuesta["resultados"]) != len(lote):
                            raise ValueError("El backend devolvió un lote incompleto.")

                        resultados.extend(respuesta["resultados"])
                        latencia_total += respuesta["latencia_total_ms"]

                res = pd.DataFrame(resultados)
                res = res.sort_values(
                    "riesgo_esperado", ascending=False, kind="stable"
                ).reset_index(drop=True)

                st.success(
                    f"{len(res)} CVE procesados. "
                    f"Latencia acumulada del backend: {latencia_total:.1f} ms"
                )
                st.dataframe(res, hide_index=True)
                st.download_button(
                    "Descargar cola priorizada",
                    res.to_csv(index=False),
                    "cola_priorizada.csv"
                )

        except Exception as e:
            st.error(f"No se pudo completar el procesamiento del CSV: {e}")

with tab3:
    if st.button("Actualizar"):
        pass
    try:
        m = requests.get(f"{API}/monitor", timeout=10).json()
        if m.get("total_predicciones", 0) == 0:
            st.info("Aún no hay predicciones registradas.")
        else:
            k1, k2, k3, k4, k5 = st.columns(5)
            k1.metric("Predicciones", m["total_predicciones"])
            k2.metric("Latencia media (ms)", m["latencia_media_ms"])
            k3.metric("Latencia p95 (ms)", m["latencia_p95_ms"])
            k4.metric("PSI clases", m["psi_clases"])
            k5.metric("PSI largo descripción", m["psi_largo_descripcion"])
            orden = lambda dic: {f"{i+1}. {k}": v for i, (k, v) in enumerate(dic.items())}
            st.bar_chart(pd.DataFrame({"observada": orden(m["distribucion_predicha"]),
                                       "referencia (prueba)": orden(m["distribucion_referencia"])}),
                         height=220, stack=False)
            if m["alerta_deriva"]:
                st.warning("Deriva detectada (PSI > 0,2): revisar y reentrenar el modelo.")
            elif m["alerta_deriva"] is None:
                st.caption("La alerta de deriva se activa con al menos 200 predicciones.")
            else:
                st.success("Sin deriva relevante (PSI ≤ 0,2).")
            st.caption(f"Modelo activo: {m['modelo_activo']}")
    except Exception as e:
        st.error(f"Backend no disponible: {e}")
