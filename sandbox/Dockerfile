# The disposable machine every package runs in.
FROM node:22-bookworm-slim AS node

FROM ubuntu:24.04 AS skipwait
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
COPY skipwait.c /
RUN gcc -O2 -Wall -Werror -shared -fPIC -o /skipwait.so /skipwait.c

FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace python3 python3-pip python3-venv ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=skipwait /skipwait.so /usr/lib/skipwait.so
# Only root may enter /trace, and packages never run as root.
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && userdel --remove ubuntu && useradd --create-home --uid 1000 --shell /bin/bash dev \
 && install -d -m 700 /trace
COPY run.sh modules.py import_all.py use.mjs use.py /
RUN chmod 755 /run.sh
USER dev
WORKDIR /home/dev
