#!/usr/bin/env bash
# Install or update the containment enforcer. Run as your normal user: it uses sudo to
# copy files. It never enables or starts the service. If an older version is running,
# it is stopped first, which undoes anything in effect.
set -euo pipefail
umask 022

if [[ $EUID -eq 0 ]]; then
    echo "Run this as your normal user, not root." >&2
    exit 1
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
prefix=/opt/aegiszero-enforcer
config=/etc/aegiszero
master=$root/secrets/response_master_key

if [[ ! -s $master ]]; then
    echo "Run \"$root/aegis.sh init\" first to create the secrets." >&2
    exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
cp -- "$root"/response/enforcer/*.py "$stage/"
rm -f -- "$stage/__init__.py"
# The agent uses the same file, so both use the same asset ID.
cp -- "$root/agent/identity.py" "$stage/identity.py"
asset_id=$(/usr/bin/python3 -I -B -c \
    'import runpy, sys; print(runpy.run_path(sys.argv[1])["device_asset_id"]())' \
    "$stage/identity.py")

if systemctl is-active --quiet aegis-enforcer.service; then
    echo "Stopping the running enforcer, which undoes anything in effect."
    sudo systemctl stop aegis-enforcer.service
fi
sudo install -d -m 0755 "$config"
sudo rm -rf -- "$prefix"
sudo install -d -m 0755 "$prefix"
sudo install -m 0644 -- "$stage"/*.py "$prefix/"

# Only this device's own key is installed. The master key stays in the project folder.
/usr/bin/python3 -I -B "$stage" derive-key "$asset_id" <"$master" |
    sudo sh -c 'umask 077; cat > "$1.new" && mv -- "$1.new" "$1"' sh "$config/enforcer-key"
if ! sudo test -e "$config/enforcer.toml"; then
    sed "s/ASSET_ID/$asset_id/" "$root/infra/enforcer.toml.example" |
        sudo sh -c 'umask 022; cat > "$1"' sh "$config/enforcer.toml"
fi
sudo install -m 0644 "$root/infra/aegis-enforcer.service" \
    /etc/systemd/system/aegis-enforcer.service
sudo systemctl daemon-reload

echo "Installed for $asset_id. It is in dry-run mode unless you changed its settings."
echo "Review $config/enforcer.toml before starting the service."
