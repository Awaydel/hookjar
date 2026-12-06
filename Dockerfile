FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOOKJAR_DB=/data/requests.db

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install . \
    && adduser --disabled-password --gecos "" hookjar \
    && mkdir -p /data \
    && chown -R hookjar:hookjar /data /app

USER hookjar

VOLUME ["/data"]
EXPOSE 4040

ENTRYPOINT ["hookjar"]
CMD ["listen", "--host", "0.0.0.0", "--port", "4040"]
