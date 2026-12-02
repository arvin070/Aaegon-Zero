#!/usr/bin/env bash
# Install or update the telemetry agent. Run as your normal user: it builds
# unprivileged, then uses sudo to copy files. It never enables or starts the service,
# but restarts it after an update if it was already running.
set -euo pipefail
umask 022

if [[ $EUID -eq 0 ]]; then
    echo "Run this as your normal user, not root." >&2
    exit 1
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
prefix=/opt/aegiszero-agent
config=/etc/aegiszero
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
release=$stage/release
mkdir -p "$release/lib"

# The service cannot read home directories, so it needs its own Python.
UV_PYTHON_INSTALL_DIR=$stage/python uv python install --no-bin 3.12
pythons=("$stage"/python/cpython-3.12.*)
mv -- "${pythons[0]}" "$release/python"

# Hash-checked wheels only, so no package build scripts run.
uv export --project "$root" --frozen --quiet --no-dev --extra agent \
    --no-emit-project --output-file "$stage/requirements.txt" >/dev/null
uv pip install --python "$release/python/bin/python3.12" --target "$release/lib" \
    --require-hashes --only-binary :all: --requirements "$stage/requirements.txt"
cp -R -- "$root/agent" "$root/shared" "$release/lib/"
find "$release/lib" -type d -name __pycache__ -prune -exec rm -rf -- {} +

# Copied without preserving ownership, so root owns everything the service runs.
sudo install -d -m 0755 "$prefix" "$config"
sudo rm -rf -- "$prefix/new"
sudo install -d -m 0755 "$prefix/new"
sudo cp -R -- "$release/python" "$release/lib" "$prefix/new/"
sudo chmod -R u=rwX,go=rX "$prefix/new"

was_active=false
if systemctl is-active --quiet aegis-agent.service; then
    was_active=true
    sudo systemctl stop aegis-agent.service
fi
sudo rm -rf -- "$prefix/python" "$prefix/lib"
sudo mv -- "$prefix/new/python" "$prefix/new/lib" "$prefix/"
sudo rmdir -- "$prefix/new"

if ! sudo test -e "$config/agent.env"; then
    sudo install -m 0644 "$root/infra/agent.env.example" "$config/agent.env"
fi
if ! sudo test -s "$config/agent-token"; then
    sudo sh -c 'umask 077; openssl rand -hex 32 > "$1"' sh "$config/agent-token"
fi
sudo install -m 0644 "$root/infra/aegis-agent.service" \
    /etc/systemd/system/aegis-agent.service
sudo systemctl daemon-reload

if $was_active; then
    sudo systemctl start aegis-agent.service
fi

echo "Installed. This device's asset ID:"
PYTHONPATH=$prefix/lib "$prefix/python/bin/python3.12" -P -s -B -m agent identity
echo "To authorize it, add the ID to AEGIS_AUTHORIZED_ASSETS in $config/agent.env."
