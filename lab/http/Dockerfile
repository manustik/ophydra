FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_HTTP_PORT=8080

WORKDIR /app

COPY server.py /app/server.py

RUN addgroup -S lab && adduser -S -G lab lab \
    && chmod 0555 /app/server.py

USER lab

EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=2s --start-period=2s --retries=10 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=1).read()"]

ENTRYPOINT ["python", "-u", "/app/server.py"]
