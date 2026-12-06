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
# App Runner / ALB health check: GET /healthz
CMD ["helperbot", "serve", "--addr", "0.0.0.0:8080"]
