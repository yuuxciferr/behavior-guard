# The pretend internet. The package under test can talk to it, but not enter it.
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables openssl python3 \
 && rm -rf /var/lib/apt/lists/*
COPY start.sh server.py /
CMD ["bash", "/start.sh"]
