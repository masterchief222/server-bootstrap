#!/usr/bin/env bash
set -euo pipefail

# Install Docker Engine + plugins from Docker's official apt repo (or a mirror of it).
#
# Usage:
#   sudo ./install-docker.sh
#   sudo DOCKER_USER=alireza ./install-docker.sh        # when running from a root shell
#
# Optional environment:
#   DOCKER_USER      user added to the docker group (default: $SUDO_USER)
#   DOCKER_APT_URL   base of the Docker apt repo (default: https://download.docker.com/linux)
#                    Point it at a mirror that copies download.docker.com's layout
#                    when the official host is blocked.
#   REGISTRY_MIRROR  Docker Hub pull-through mirror for daemon.json, e.g.
#                    https://mirror.cloud.ir  (Docker Hub is rate-limited/blocked from Iran).
#                    Empty = no mirror.
#   LOG_MAX_SIZE / LOG_MAX_FILE   json-file log rotation (default 50m / 3).
#                    Without rotation a crash-looping container fills the disk.
#
# Re-running is safe: packages are upgraded in place, and an existing
# /etc/docker/daemon.json is never overwritten.

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run with sudo or as root" >&2
    exit 1
fi

DOCKER_APT_URL="${DOCKER_APT_URL:-https://download.docker.com/linux}"
DOCKER_APT_URL="${DOCKER_APT_URL%/}"
REGISTRY_MIRROR="${REGISTRY_MIRROR:-}"
LOG_MAX_SIZE="${LOG_MAX_SIZE:-50m}"
LOG_MAX_FILE="${LOG_MAX_FILE:-3}"

echo "=== Docker Installation Script ==="

# Docker publishes a separate repo per distro, so resolve it instead of
# hardcoding ubuntu (a Debian box would 404 on apt-get update).
if [[ ! -r /etc/os-release ]]; then
    echo "Cannot read /etc/os-release - unsupported system" >&2
    exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release

case "${ID:-}" in
    ubuntu)
        DOCKER_DISTRO="ubuntu"
        CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
        ;;
    debian)
        DOCKER_DISTRO="debian"
        CODENAME="${VERSION_CODENAME:-}"
        ;;
    *)
        echo "Unsupported distro '${ID:-unknown}'. This script handles Ubuntu and Debian only." >&2
        exit 1
        ;;
esac

if [[ -z "$CODENAME" ]]; then
    echo "Could not determine release codename from /etc/os-release" >&2
    exit 1
fi

ARCH="$(dpkg --print-architecture)"
echo "Detected: $DOCKER_DISTRO $CODENAME ($ARCH), repo $DOCKER_APT_URL/$DOCKER_DISTRO"

export DEBIAN_FRONTEND=noninteractive
# A fresh server often has apt-daily / unattended-upgrades holding the dpkg lock
# for the first minutes; wait for it instead of failing.
APT_OPTS=(-o DPkg::Lock::Timeout=300)

# 1. Remove distro packages that conflict with docker-ce (Docker's documented step).
echo "[1/6] Removing conflicting distro packages (if any)..."
CONFLICTS=()
for pkg in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do
    if dpkg -s "$pkg" >/dev/null 2>&1; then CONFLICTS+=("$pkg"); fi
done
if ((${#CONFLICTS[@]})); then
    apt-get "${APT_OPTS[@]}" remove -y "${CONFLICTS[@]}"
else
    echo "none installed"
fi

# 2. Prerequisites
echo "[2/6] Updating apt and installing prerequisites..."
apt-get "${APT_OPTS[@]}" update -y
apt-get "${APT_OPTS[@]}" install -y ca-certificates curl

# 3. Docker GPG key. Retries: links from Iran drop often enough to matter.
echo "[3/6] Adding Docker GPG key..."
install -m 0755 -d /etc/apt/keyrings
curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 15 \
    "$DOCKER_APT_URL/$DOCKER_DISTRO/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

# 4. Docker repository, deb822 format (what Docker's docs use now). Drop the old
#    one-line list from earlier runs so apt does not see the repo twice.
echo "[4/6] Adding Docker repository..."
rm -f /etc/apt/sources.list.d/docker.list
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: $DOCKER_APT_URL/$DOCKER_DISTRO
Suites: $CODENAME
Components: stable
Architectures: $ARCH
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get "${APT_OPTS[@]}" update -y

# 5. Engine and plugins
echo "[5/6] Installing Docker Engine and plugins..."
apt-get "${APT_OPTS[@]}" install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# 6. daemon.json, services, docker group
echo "[6/6] Configuring daemon, services and docker group..."
install -m 0755 -d /etc/docker
if [[ -s /etc/docker/daemon.json ]]; then
    echo "/etc/docker/daemon.json already exists - left untouched."
else
    MIRRORS=""
    if [[ -n "$REGISTRY_MIRROR" ]]; then
        MIRRORS=$(printf ',\n  "registry-mirrors": ["%s"]' "${REGISTRY_MIRROR%/}")
    fi
    cat > /etc/docker/daemon.json <<EOF
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "$LOG_MAX_SIZE", "max-file": "$LOG_MAX_FILE" }$MIRRORS
}
EOF
    echo "wrote /etc/docker/daemon.json"
    DAEMON_JSON_WRITTEN=1
fi

groupadd -f docker
systemctl enable --now docker.service containerd.service
# Restart only to load a daemon.json written just now: on a re-run against a live
# host, a restart would bounce every running container.
if [[ "${DAEMON_JSON_WRITTEN:-0}" == 1 ]]; then
    systemctl restart docker.service
fi

# $SUDO_USER is empty when the script is run from a root shell rather than via
# sudo; without this guard `usermod -aG docker` would fail and set -e would abort.
TARGET_USER="${DOCKER_USER:-${SUDO_USER:-}}"
if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]] && id -u "$TARGET_USER" >/dev/null 2>&1; then
    usermod -aG docker "$TARGET_USER"
    echo "Added '$TARGET_USER' to the docker group."
    GROUP_NOTE="Log out and back in (or run 'newgrp docker') before using docker without sudo."
else
    echo "No non-root target user detected - skipping docker group membership."
    GROUP_NOTE="Run 'sudo usermod -aG docker <username>' manually, or re-run with DOCKER_USER=<username>."
fi

echo "=== Docker installation completed ==="
docker --version
docker compose version
docker info --format 'Registry mirrors: {{.RegistryConfig.Mirrors}}' 2>/dev/null || true
echo "NOTE: ports published by containers bypass ufw (Docker writes iptables directly)."
echo "$GROUP_NOTE"
