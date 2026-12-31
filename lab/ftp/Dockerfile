FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_FTP_PORT=2121

WORKDIR /app
COPY server.py /app/server.py
USER nobody

EXPOSE 2121
CMD ["python", "/app/server.py"]
