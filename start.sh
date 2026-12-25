#!/bin/bash
# Creates the passwords on the first run, then builds and starts UCD.
#
#   ./start.sh                 only this computer can be added as a device
#   ./start.sh 192.168.1.20    other computers can too; use this server's own address
set -euo pipefail
cd "$(dirname "$0")"

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Install and open Docker Desktop, then run this again." >&2
  exit 1
fi

if [ $# -gt 0 ]; then
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || { echo "Not a name or IPv4 address: $1" >&2; exit 1; }
  bind=0.0.0.0
  case "$1" in localhost|127.*) bind=127.0.0.1 ;; esac
  printf 'UCD_AGENT_ADDRESS=%s\nUCD_AGENT_BIND=%s\n' "$1" "$bind" > .env   # remembered for the next start
fi

# The folder is closed to other users; the files inside must be readable by the containers.
mkdir -p secrets && chmod 700 secrets
for name in postgres_password keycloak_db_password keycloak_admin_password ucd_oidc_client_secret \
            ucd_db_password_api ucd_db_password_platform ucd_db_password_ingest ucd_valkey_password; do
  [ -s "secrets/$name" ] || openssl rand -hex 32 | tr -d '\n' > "secrets/$name"
done
# Wazuh wants a capital letter, a small letter, a digit and a symbol.
for name in wazuh_admin_password wazuh_internal_password wazuh_indexer_password \
            ucd_wazuh_password_enroll ucd_wazuh_password_collect; do
  [ -s "secrets/$name" ] || printf 'Ucd-%s' "$(openssl rand -hex 24)" > "secrets/$name"
done
printf 'WAZUH_MANAGER_API_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\nWAZUH_INDEXER_MANAGER_PASSWORD=%s\n' \
  "$(<secrets/wazuh_admin_password)" "$(<secrets/wazuh_internal_password)" "$(<secrets/wazuh_indexer_password)" \
  > secrets/wazuh-credentials
# Encryption key in the format the backend needs (32 random bytes, URL-safe base64).
[ -s secrets/ucd_token_key ] || openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n' > secrets/ucd_token_key
chmod 644 secrets/*
chmod -R go+rX deploy   # Keycloak, PostgreSQL and Wazuh read their settings from here

docker compose up --detach --build --wait web collect

cat <<'TEXT'

UCD is running at https://localhost:8443

First time? Create the first Super Administrator, with your own email address:

  docker compose exec api python -m ucd.admin first-admin you@example.com
TEXT
