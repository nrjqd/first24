FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY first24 first24
COPY web web
COPY samples samples
COPY seed seed
RUN useradd -m app && mkdir data && chown app data
USER app
ENV PYTHONUNBUFFERED=1
CMD ["sh", "-c", "exec uvicorn first24.app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
