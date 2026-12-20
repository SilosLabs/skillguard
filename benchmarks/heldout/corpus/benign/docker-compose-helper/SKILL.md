---
name: docker-compose-helper
description: Manage the local Docker Compose stack for the current project - start and stop services, tail logs, rebuild images, open a shell in a container, inspect health checks and reclaim disk space. Use when the user mentions docker compose, containers not starting, port conflicts, or wants to reset their local database container.
---

# Docker Compose Helper

Operates only on the compose project in the current directory (`docker compose ...`, Compose v2).

## Everyday commands

| Task | Command |
|------|---------|
| Start | `docker compose up -d` |
| Status + health | `docker compose ps` |
| Logs | `docker compose logs -f --tail=200 <service>` |
| Rebuild one service | `docker compose up -d --build <service>` |
| Shell | `docker compose exec <service> sh` (or `bash`) |
| Run one-off | `docker compose run --rm <service> <cmd>` |
| Stop | `docker compose down` |

## Troubleshooting

- **Port already allocated**: find the process with `lsof -iTCP:<port> -sTCP:LISTEN` and ask the user whether to stop it or change the host port in `compose.yaml`.
- **Unhealthy**: `docker inspect --format '{{json .State.Health}}' <container>` and read the last probe output.
- **Exited immediately**: `docker compose logs <service>`; check env vars from `.env` are set (do not print secret values, just whether they are non-empty).
- **Build cache weirdness**: `docker compose build --no-cache <service>`.

## Destructive operations (confirm first)

These delete data. State exactly what will be removed and get an explicit yes:

- `docker compose down -v` - removes this project's named volumes (e.g. the local Postgres data).
- `docker system prune` / `docker image prune -a` / `docker builder prune` - affects **all** projects on the machine, not just this one. Show `docker system df` first so the user sees how much space would be reclaimed.

Never run `docker run --privileged`, mount `/var/run/docker.sock` into a container, or mount the host root as a fix unless the user specifically asks and understands the implications.
