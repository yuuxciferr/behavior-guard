# The disposable machine every package runs in.
FROM node:22-bookworm-slim AS node

FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace python3 python3-pip python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && userdel --remove ubuntu && useradd --create-home --uid 1000 --shell /bin/bash dev
COPY home/ /home/dev/
COPY run.sh modules.py import_all.py /
RUN chown -R dev:dev /home/dev && chmod 755 /run.sh
USER dev
WORKDIR /home/dev
