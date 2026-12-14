FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY license_server.py .
ENV LICENSE_DB=/data/licencias.db
VOLUME /data
CMD ["sh", "-c", "uvicorn license_server:app --host 0.0.0.0 --port ${PORT:-8080}"]
