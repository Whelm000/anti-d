FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY bgclient.py /srv/bgclient.py
ENV VICTIM_IP=10.20.100.10 VICTIM_PORT=8080
# PID1 only keeps the container alive; run.py starts one bgclient (or the prober)
# per container with the run's environment through docker exec.
CMD ["sleep", "infinity"]
