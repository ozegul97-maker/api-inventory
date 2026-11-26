FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APIINV_DATA=/data \
    APIINV_HOST=0.0.0.0 \
    PORT=8000

RUN useradd --create-home --uid 1000 app && mkdir /data && chown app:app /data
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY collector collector
COPY normalizer normalizer
COPY inventory inventory
COPY specdiff specdiff
COPY analyzers analyzers
COPY drift drift
COPY risk risk
COPY engine engine
COPY forwarder forwarder
COPY webapp webapp

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ['PORT'])"

CMD ["python", "-m", "webapp"]
