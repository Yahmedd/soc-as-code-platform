#!/usr/bin/env bash
# Fetch the upstream Ansible code this lab depends on, pinned to the commits that were tested.
set -euo pipefail
VENDOR="$(cd "$(dirname "$0")/.." && pwd)/ansible/vendor"
mkdir -p "$VENDOR"

fetch() { # name url commit
  if [ ! -d "$VENDOR/$1/.git" ]; then git clone --quiet "$2" "$VENDOR/$1"; fi
  git -C "$VENDOR/$1" fetch --quiet origin
  git -C "$VENDOR/$1" checkout --quiet "$3"
  echo "$1 -> $3"
}

fetch wazuh-ansible https://github.com/wazuh/wazuh-ansible.git v4.14.3
fetch ansible-MISP  https://github.com/juju4/ansible-MISP.git  1a84c731f2a3d1e1cb0d1efbb5abb881ed8b59f4  # upstream on 2026-04-25

# Lab fixes for Ubuntu 24.04 + MISP 2.5 (Apache, MySQL, Redis, Supervisor)
if git -C "$VENDOR/ansible-MISP" apply --check "$VENDOR/../../patches/ansible-MISP-ubuntu2404.patch" 2>/dev/null; then
  git -C "$VENDOR/ansible-MISP" apply "$VENDOR/../../patches/ansible-MISP-ubuntu2404.patch"
  echo "ansible-MISP: Ubuntu 24.04 patch applied"
fi
