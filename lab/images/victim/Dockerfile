FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY app.py /srv/app.py
ENV PORT=8080 LOGIN_TARGET_MS=60 ASSET_BYTES=5242880 STREAM_HOLD_S=60
EXPOSE 8080
CMD ["python3", "-u", "/srv/app.py"]
