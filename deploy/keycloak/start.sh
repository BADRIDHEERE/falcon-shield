#!/bin/bash
# Keycloak reads passwords from the environment only; set them for its process alone.
set -euo pipefail
export KC_DB_PASSWORD="$(</run/secrets/keycloak_db_password)"
export KC_BOOTSTRAP_ADMIN_PASSWORD="$(</run/secrets/keycloak_admin_password)"
export UCD_OIDC_CLIENT_SECRET="$(</run/secrets/ucd_oidc_client_secret)"
exec /opt/keycloak/bin/kc.sh start --import-realm
