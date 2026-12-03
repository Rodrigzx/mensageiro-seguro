FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY openssl /ac/openssl
COPY scripts /ac/scripts
RUN chmod +x /ac/scripts/*.sh
WORKDIR /ac
