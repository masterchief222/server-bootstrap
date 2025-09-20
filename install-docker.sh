#!/bin/bash
set -e

# Ensure script is run with sudo/root
if [[ $EUID -ne 0 ]]; then
   echo "This script must be run with sudo or as root"
   exit 1
fi

echo "=== Docker Installation Script ==="

# 1. Update apt and install prerequisites
echo "[1/6] Updating apt and installing prerequisites..."
apt-get update -y
apt-get install -y ca-certificates curl gnupg lsb-release

# 2. Create keyrings directory
echo "[2/6] Creating /etc/apt/keyrings directory..."
install -m 0755 -d /etc/apt/keyrings

# 3. Add Docker GPG key
echo "[3/6] Adding Docker official GPG key..."
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

# 4. Add Docker repository
echo "[4/6] Adding Docker repository to apt sources..."
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | \
  tee /etc/apt/sources.list.d/docker.list > /dev/null
apt-get update -y

# 5. Install Docker Engine and plugins
echo "[5/6] Installing Docker Engine and plugins..."
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# 6. Configure Docker group and enable services
echo "[6/6] Configuring Docker group and enabling services..."
groupadd docker || true
usermod -aG docker $SUDO_USER
systemctl enable docker.service
systemctl enable containerd.service

echo "=== Docker installation completed ==="
