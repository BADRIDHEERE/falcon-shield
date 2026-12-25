#!/bin/bash
# Creates the passwords on the first run, then builds and starts UCD.
set -euo pipefail
cd "$(dirname "$0")"

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Install and open Docker Desktop, then run this again." >&2
  exit 1
fi

# The folder is closed to other users; the files inside must be readable by the containers.
mkdir -p secrets && chmod 700 secrets
for name in postgres_password keycloak_db_password keycloak_admin_password ucd_oidc_client_secret \
            ucd_db_password_api ucd_db_password_platform ucd_valkey_password; do
  [ -s "secrets/$name" ] || openssl rand -hex 32 | tr -d '\n' > "secrets/$name"
done
# Encryption key in the format the backend needs (32 random bytes, URL-safe base64).
[ -s secrets/ucd_token_key ] || openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n' > secrets/ucd_token_key
chmod 644 secrets/*
chmod -R go+rX deploy   # Keycloak and PostgreSQL read their settings from here

docker compose up --detach --build --wait web

cat <<'TEXT'

UCD is running at https://localhost:8443

First time? Create the first Super Administrator, with your own email address:

  docker compose exec api python -m ucd.admin first-admin you@example.com
TEXT
