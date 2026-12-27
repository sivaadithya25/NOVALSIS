FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NOVALSIS_DATA=/data NOVALSIS_HOSTED=1 NOVALSIS_CHROMIUM=/usr/bin/chromium
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends chromium libzbar0 fonts-liberation \
    && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 novalsis && install -d -o novalsis /data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Playwright's bundled Node driver requires libatomic on slim Debian.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/* && python -m playwright --version
COPY backend/ backend/
COPY web/ web/
RUN sed -i 's/value="novalsis-demo"//g;s|Demo accounts: investigator / novalsis-demo<br>reviewer / novalsis-review|Temporary hosted demo. Use synthetic data only. Ask the host for credentials.|g' web/index.html
COPY verify_evidence.py .
USER novalsis
EXPOSE 8000
CMD ["sh","-c","exec python -m uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
