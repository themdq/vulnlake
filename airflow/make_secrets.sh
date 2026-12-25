#!/bin/bash
# Makes the server's own secrets, once. They stay in airflow/secrets, which git ignores.
# Run it as the user with ID 1000, the one that Airflow has in its container.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[ "$(id -u)" = 1000 ] || { echo "run this as the user with ID 1000" >&2; exit 1; }
[ ! -e secrets ] || { echo "airflow/secrets exists already, so nothing was changed"; exit 0; }
rm -rf secrets.new
mkdir secrets.new
database=$(openssl rand -hex 32)
echo "POSTGRES_PASSWORD=$database" > secrets.new/postgres.env
cat > secrets.new/airflow.env << END
AIRFLOW__DATABASE__SQL_ALCHEMY_CONN=postgresql+psycopg2://airflow:$database@postgres:5432/airflow
AIRFLOW__CORE__FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
AIRFLOW__API__SECRET_KEY=$(openssl rand -hex 32)
AIRFLOW__API_AUTH__JWT_SECRET=$(openssl rand -hex 64)
END
echo "{\"admin\": \"$(openssl rand -hex 16)\"}" > secrets.new/ui-passwords.json
mv secrets.new secrets
echo "made airflow/secrets"
