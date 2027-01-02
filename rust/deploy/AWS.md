# Deploying the Helper Bot website on AWS

The server is a single Rust binary that needs `git` on the host to clone repositories. The
`Dockerfile` in the parent folder builds a small image that has both. It serves the whole site
(HTML/CSS/JS are compiled into the binary), so there is nothing else to host.

Health check path: `GET /healthz`. Listen port: `8080`.

## Option A — AWS App Runner (simplest)

1. Build and push the image to Amazon ECR:
   ```bash
   cd rust
   aws ecr create-repository --repository-name helperbot
   ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
   REGION=$(aws configure get region)
   aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
   docker build -t "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com/helperbot:latest" .
   docker push "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com/helperbot:latest"
   ```
2. In the App Runner console: **Create service → Container registry → Amazon ECR**, pick the image.
3. Port `8080`. Health check: HTTP, path `/healthz`.
4. Give the instance at least 1 vCPU / 2 GB — cloning and scanning a repo is CPU- and disk-bound.
5. Deploy. App Runner gives you an HTTPS URL and terminates TLS, so the server sees
   `X-Forwarded-For` (used for the per-IP rate limit) and `X-Forwarded-Proto` for HSTS.

## Option B — ECS on Fargate (more control)

1. Push the image to ECR (as above).
2. Task definition: the one container, port `8080`, 1 vCPU / 2 GB, a writable ephemeral volume
   mounted at `/tmp` (jobs are written there and reaped after an hour).
3. Service behind an Application Load Balancer; target group health check `/healthz`.
4. Put the ALB behind CloudFront or ACM for HTTPS.

## Tuning (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `HELPERBOT_MAX_REPO_MB` | 200 | Reject repositories larger than this. |
| `HELPERBOT_MAX_FILES` | 20000 | Reject repositories with more files than this. |
| `HELPERBOT_CLONE_TIMEOUT` | 90 | Seconds a clone may take before it is killed. |
| `HELPERBOT_JOB_TTL` | 3600 | Seconds a finished job's zip is kept before deletion. |
| `HELPERBOT_RATE` | 12 | Repositories one IP may submit per hour. |
| `HELPERBOT_MAX_QUEUE` | 20 | Jobs waiting or running before new ones get 503. |
| `HELPERBOT_PARALLEL` | 2 | Jobs that work at the same time. Each needs memory, so raise it only with more of that. |
| `HELPERBOT_KEEP` | 30 | Finished jobs whose downloads stay on the disk. Older ones make room first. |
| `HELPERBOT_MAX_CONNECTIONS` | 1000 | Open connections in total. One address gets at most half of them. |
| `HELPERBOT_CLOUDFLARE` | off | Set to 1 if visitors can only come through Cloudflare, so that each visitor is counted and not Cloudflare itself. |
| `HELPERBOT_WORKDIR` | `$TMPDIR/helperbot-jobs` | Where clones and zips are written. |

## Notes on safety

- The server only ever clones over HTTPS from `github.com`, shallow (`--depth 1`), with git prompts
  and credential helpers disabled, so it cannot be steered to a private host or an SSH remote.
- A submitted repository is scanned and hardened on a **copy**; the hardening agent cannot modify
  any existing file (it is proven by a SHA-256 check), so a malicious repo cannot get the server to
  rewrite anything.
- Jobs and their files live only under `HELPERBOT_WORKDIR` and are deleted after `HELPERBOT_JOB_TTL`.
