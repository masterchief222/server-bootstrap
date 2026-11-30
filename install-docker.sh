#!/usr/bin/env bash
set -euo pipefail

# Install Docker Engine + plugins from Docker's official apt repo.
#
# Usage:
#   sudo ./install-docker.sh
#   sudo DOCKER_USER=alireza ./install-docker.sh   # when running from a root shell
#
# The user added to the docker group is DOCKER_USER, falling back to SUDO_USER.

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run with sudo or as root" >&2
    exit 1
fi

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

echo "Detected: $DOCKER_DISTRO $CODENAME ($(dpkg --print-architecture))"

# 1. Update apt and install prerequisites
echo "[1/6] Updating apt and installing prerequisites..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y ca-certificates curl

# 2. Create keyrings directory
echo "[2/6] Creating /etc/apt/keyrings directory..."
install -m 0755 -d /etc/apt/keyrings

# 3. Add Docker GPG key
echo "[3/6] Adding Docker official GPG key..."
curl -fsSL "https://download.docker.com/linux/${DOCKER_DISTRO}/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

# 4. Add Docker repository
echo "[4/6] Adding Docker repository to apt sources..."
printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
    "$(dpkg --print-architecture)" "$DOCKER_DISTRO" "$CODENAME" \
    > /etc/apt/sources.list.d/docker.list
apt-get update -y

# 5. Install Docker Engine and plugins
echo "[5/6] Installing Docker Engine and plugins..."
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# 6. Enable services and grant docker group membership
echo "[6/6] Enabling services and configuring docker group..."
groupadd -f docker
systemctl enable --now docker.service containerd.service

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
echo "$GROUP_NOTE"
