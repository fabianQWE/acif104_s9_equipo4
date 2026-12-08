# Imagen base de Python
FROM python:3.13-slim

# Informacion del proyecto
LABEL maintainer="Alvaro Vergara"
LABEL description="Sistema de priorizacion CVE - ACIF104 Equipo 4"

# Configuracion del entorno
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TF_CPP_MIN_LOG_LEVEL=2

# Directorio de trabajo
WORKDIR /app

# Dependencias del sistema
RUN apt-get update && \
    apt-get install -y --no-install-recommends libgomp1 && \
    rm -rf /var/lib/apt/lists/*

# Instalacion de dependencias Python
COPY requirements.txt .

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copia del codigo fuente
COPY app/ ./app/
COPY scripts/ ./scripts/

# Copia de los modelos entrenados
COPY models/ ./models/

# Usuario sin privilegios administrativos
RUN useradd --create-home appuser
USER appuser

# Puertos del sistema
EXPOSE 8000 8501

# Inicio del backend FastAPI
CMD ["uvicorn", "app.backend.api:app", "--host", "0.0.0.0", "--port", "8000"]