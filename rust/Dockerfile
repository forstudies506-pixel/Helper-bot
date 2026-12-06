# Helper Bot website — single static binary + git, for AWS App Runner / ECS / Fargate.
# Build context is this folder (rust/).
FROM rust:1-bookworm AS build
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
# git is needed to clone the repositories users submit; ca-certificates for HTTPS to github.com.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home app
COPY --from=build /app/target/release/helperbot /usr/local/bin/helperbot
USER app
ENV HELPERBOT_WORKDIR=/tmp/helperbot-jobs \
    HELPERBOT_MAX_REPO_MB=200 \
    HELPERBOT_MAX_FILES=20000 \
    HELPERBOT_CLONE_TIMEOUT=90
EXPOSE 8080
# Honor the platform's assigned $PORT (Render sets it; App Runner defaults to 8080).
# Health check: GET /healthz
CMD ["sh", "-c", "helperbot serve --addr 0.0.0.0:${PORT:-8080}"]
