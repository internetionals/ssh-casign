# shellcheck shell=sh
# Sourced by the ci/ scripts: sets $PODMAN to the container client to use.
#
# In a Forgejo job the runner mounts its Podman socket at /var/run/docker.sock
# (runner config: container.docker_host), and the job's podman is only a client
# of it. Elsewhere the local podman is used, or whatever PODMAN says.
if [ -z "${PODMAN:-}" ]; then
  if [ -z "${CONTAINER_HOST:-}" ] && [ -n "${CI:-}" ] && [ -S /var/run/docker.sock ]; then
    export CONTAINER_HOST=unix:///var/run/docker.sock
  fi
  if [ -n "${CONTAINER_HOST:-}" ]; then
    PODMAN="podman --remote"
  elif [ -n "${CI:-}" ]; then
    echo "No container socket: set container.docker_host in the runner's config," \
      "or CONTAINER_HOST in the job." >&2
    exit 1
  else
    PODMAN=podman
  fi
fi
