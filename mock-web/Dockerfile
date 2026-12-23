# trixie: Debian 13's OpenSSL 3.5, so TLS on TCP negotiates X25519MLKEM768
FROM python:3.13-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app.py .
RUN useradd --system --uid 10004 --no-create-home web
USER web
EXPOSE 8444/tcp 8444/udp
CMD ["python", "app.py"]
