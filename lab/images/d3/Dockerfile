FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git build-essential \
 && rm -rf /var/lib/apt/lists/*

# Pin the commit at first build; record the hash in the run manifest.
ARG KITSUNE_REPO=https://github.com/ymirsky/Kitsune-py.git
ARG KITSUNE_COMMIT=master
RUN git clone "$KITSUNE_REPO" /opt/kitsune \
 && cd /opt/kitsune && git checkout "$KITSUNE_COMMIT" \
 && git rev-parse HEAD > /opt/kitsune/COMMIT

RUN pip install --no-cache-dir -r /opt/kitsune/requirements.txt 2>/dev/null \
 || pip install --no-cache-dir numpy scipy scikit-learn tqdm

COPY run_kitsune.py /opt/kitsune/run_kitsune.py

# Fails the build if upstream's API moved. Fix run_kitsune.py, not the adapter.
RUN python3 /opt/kitsune/run_kitsune.py --selftest

ENV KITSUNE_REPO=/opt/kitsune KITSUNE_CMD=/opt/kitsune/run_kitsune.py
VOLUME ["/models", "/runs"]
CMD ["sleep", "infinity"]
