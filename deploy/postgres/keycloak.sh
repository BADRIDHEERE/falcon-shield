#!/bin/bash
# Runs once, when the database server is created: a separate database for Keycloak.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U postgres -v pw="$(</run/secrets/keycloak_db_password)" <<'SQL'
CREATE ROLE keycloak LOGIN PASSWORD :'pw';
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE keycloak, ucd FROM PUBLIC;
SQL
