FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
WORKDIR /app
COPY server.py ./server.py
COPY web ./web
RUN pip install --no-cache-dir qrcode==8.2 && mkdir -p /data && useradd --system --uid 10001 appuser && chown -R appuser:appuser /data
USER appuser
EXPOSE 8080
CMD ["python", "server.py"]
