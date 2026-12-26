FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY txgen.py /srv/txgen.py
ENV CONTROL_PORT=9000 LAB_CIDR=10.20.0.0/16
EXPOSE 9000
CMD ["python3", "-u", "/srv/txgen.py"]
