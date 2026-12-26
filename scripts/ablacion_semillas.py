"""
Repeticion de la ablacion de atajos con varias semillas (Fase 4).
Proyecto ACIF104 - Equipo 4.

scripts/ablacion_atajos.py compara los escenarios con una sola semilla. Este script repite
la linea base (A) y el escenario sin atajos (D) con cinco semillas, sobre la misma particion
cronologica, para saber si la diferencia supera la variacion propia del entrenamiento.
D_mascara_completa agrega un enmascarado que elimina tambien el resto del puntaje CVSS que
la expresion regular original deja en el texto.

Salidas: outputs/tablas/ablacion_semillas.csv y outputs/tablas/ablacion_semillas_resumen.csv
Ejecucion: python scripts/ablacion_semillas.py   (aprox. 10 min en CPU de 2 nucleos)
"""
import re

import pandas as pd

import ablacion_atajos as abl

SEMILLAS = [42, 1, 2, 3, 4]
RESTO_CVSS = re.compile(r"CVSS\s*3\.\d\s+Base Score.*", re.IGNORECASE | re.DOTALL)
enmascarar_original = abl.enmascarar_cvss


def enmascarar_completo(texto):
    return enmascarar_original(RESTO_CVSS.sub(" ", texto))


def cargar_particion():
    df = pd.read_csv(abl.DATASET)
    df["fecha_temporal"] = pd.to_datetime(df["published_date"], errors="coerce", utc=True)
    df = df.dropna(subset=["fecha_temporal", "base_severity"])
    df = df[df["vuln_status"] != "Rejected"].sort_values(["fecha_temporal", "cve_id"])
    df = df.drop_duplicates(subset=["description"], keep="first").copy()
    df["objetivo"] = df["base_severity"].map(abl.MAPA_OBJETIVO).astype(int)
    agosto = pd.Timestamp("2026-08-01", tz="UTC")
    septiembre = pd.Timestamp("2026-09-01", tz="UTC")
    f = df["fecha_temporal"]
    return df[f < agosto], df[(f >= agosto) & (f < septiembre)], df[f >= septiembre]


def main():
    train, val, test = cargar_particion()
    print("Particion:", len(train), len(val), len(test))
    escenarios = [
        ("A_base_temporal", True, False, enmascarar_original),
        ("D_sin_atajos", False, True, enmascarar_original),
        ("D_mascara_completa", False, True, enmascarar_completo),
    ]
    filas = []
    for semilla in SEMILLAS:
        abl.SEMILLA = semilla
        for nombre, calendario, mascara, funcion in escenarios:
            abl.enmascarar_cvss = funcion
            r = abl.ejecutar_escenario(nombre, "", train, val, test, calendario, mascara)
            filas.append({"semilla": semilla, "escenario": nombre, **r["prueba"]})
            pd.DataFrame(filas).round(4).to_csv(abl.SALIDA_TAB / "ablacion_semillas.csv", index=False)
    columnas = ["f1_macro", "recall_critical", "f1_prioridad_alta", "errores_no_adyacentes_pct"]
    resumen = pd.DataFrame(filas).groupby("escenario")[columnas].agg(["mean", "std", "min", "max"])
    resumen.columns = ["_".join(c) for c in resumen.columns]
    resumen.round(4).to_csv(abl.SALIDA_TAB / "ablacion_semillas_resumen.csv")
    print(resumen.round(4).T)


if __name__ == "__main__":
    main()
