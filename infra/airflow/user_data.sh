#!/bin/bash
# Sets up the Airflow server on its first boot. Terraform puts COMMIT, BUCKET and REGION
# in front. Safe to run again: secrets are kept, and every other step ends in the same state.
set -euo pipefail

REPOSITORY=${REPOSITORY:-https://github.com/themdq/vulnlake}
UV_VERSION=0.14.0
RUN_AS=airflow
BASE=/home/$RUN_AS
PROJECT=$BASE/vulnlake
SETTINGS=/etc/vulnlake
SECRETS=$SETTINGS/secrets.env
PASSWORDS=$SETTINGS/ui-passwords.json
SERVICES=(airflow@api-server airflow@scheduler airflow@dag-processor)

as_airflow() {
  runuser -u "$RUN_AS" -- env HOME="$BASE" PATH=/usr/local/bin:/usr/bin:/bin "$@"
}

# This script runs on the first boot only, so a passing problem must not end it. If every
# attempt fails, the status is that of the last one.
retry() {
  local attempt status
  for attempt in {1..30}; do
    "$@" && return 0
    status=$?
    echo "attempt $attempt of 30 failed: $*" >&2
    sleep 20
  done
  return "$status"
}

add_swap() {
  # A small server has 4 GB, which a busy day can exceed for a moment.
  if [ ! -f /swapfile ]; then
    rm -f /swapfile.new
    fallocate -l 4G /swapfile.new
    chmod 600 /swapfile.new
    mkswap /swapfile.new
    mv /swapfile.new /swapfile
  fi
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  grep -q '^/swapfile ' /proc/swaps || swapon /swapfile
}

install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  local options=(-o DPkg::Lock::Timeout=600 -o APT::Update::Error-Mode=any)
  # Ubuntu's own daily update may be running. The timeout above covers dpkg's lock, but not
  # the one on the package lists, so apt-get fails at once.
  retry apt-get "${options[@]}" update
  # The compiler is for mmh3, a PyIceberg dependency without a wheel for Python 3.14.
  retry apt-get "${options[@]}" install -y --no-install-recommends \
    build-essential ca-certificates curl git openssl postgresql
}

install_uv() {
  local arch sum file
  arch=$(uname -m)
  case $arch in
    aarch64) sum=8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef ;;
    x86_64) sum=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9 ;;
    *) echo "no uv for $arch" >&2 && return 1 ;;
  esac
  file=$(mktemp)
  curl -fsSL --retry 5 --retry-all-errors -o "$file" \
    "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$arch-unknown-linux-gnu.tar.gz"
  echo "$sum  $file" | sha256sum -c -
  tar -xzf "$file" -C /usr/local/bin --strip-components=1
  rm "$file"
}

install_project() {
  id "$RUN_AS" > /dev/null 2>&1 ||
    useradd --system --create-home --home-dir "$BASE" --shell /usr/sbin/nologin "$RUN_AS"
  as_airflow git init -q "$PROJECT"
  retry as_airflow git -C "$PROJECT" fetch -q --depth 1 "$REPOSITORY" "$COMMIT"
  as_airflow git -C "$PROJECT" checkout -q --force --detach "$COMMIT"
  # Two environments: the project's, and Airflow's. Python comes from .python-version.
  as_airflow uv sync --directory "$PROJECT" --locked --no-default-groups --group aws
  as_airflow uv sync --directory "$PROJECT/airflow" --locked --no-default-groups
}

# Made on the server, once, so they are in no Terraform file, plan or state.
write_secrets() {
  install -d -m 700 -o "$RUN_AS" -g "$RUN_AS" "$SETTINGS"
  if [ ! -f "$SECRETS" ]; then
    local database
    database=$(openssl rand -hex 32)
    install -m 600 -o "$RUN_AS" -g "$RUN_AS" /dev/null "$SECRETS.new"
    cat > "$SECRETS.new" << EOF
DATABASE_PASSWORD=$database
AIRFLOW__DATABASE__SQL_ALCHEMY_CONN=postgresql+psycopg2://airflow:$database@127.0.0.1:5432/airflow
AIRFLOW__CORE__FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
AIRFLOW__API__SECRET_KEY=$(openssl rand -hex 32)
AIRFLOW__API_AUTH__JWT_SECRET=$(openssl rand -hex 64)
EOF
    mv "$SECRETS.new" "$SECRETS"
  fi
  if [ ! -f "$PASSWORDS" ]; then
    install -m 600 -o "$RUN_AS" -g "$RUN_AS" /dev/null "$PASSWORDS.new"
    echo "{\"admin\": \"$(openssl rand -hex 16)\"}" > "$PASSWORDS.new"
    mv "$PASSWORDS.new" "$PASSWORDS"
  fi
}

write_settings() {
  cat > "$SETTINGS/airflow.env" << EOF
VULNLAKE_LAKE=aws
VULNLAKE_BUCKET=$BUCKET
AWS_REGION=$REGION
AIRFLOW_HOME=$BASE/airflow
AIRFLOW__CORE__DAGS_FOLDER=$PROJECT/airflow/dags
AIRFLOW__CORE__LOAD_EXAMPLES=False
AIRFLOW__CORE__DAGS_ARE_PAUSED_AT_CREATION=False
AIRFLOW__CORE__EXECUTOR=LocalExecutor
AIRFLOW__CORE__PARALLELISM=2
AIRFLOW__CORE__SIMPLE_AUTH_MANAGER_PASSWORDS_FILE=$PASSWORDS
AIRFLOW__API__HOST=127.0.0.1
AIRFLOW__API__PORT=8080
AIRFLOW__API__WORKERS=1
AIRFLOW__DAG_PROCESSOR__PARSING_PROCESSES=1
EOF
  # Airflow also serves task logs on port 8793, on every address. Only the security group
  # keeps that port closed.
  #
  # Ubuntu runs systemd-tmpfiles once a day. This deletes logs older than 30 days.
  echo "e $BASE/airflow/logs - - - mM:30d" > /etc/tmpfiles.d/airflow-logs.conf
  # One service per part, because `airflow standalone` does not notice when a part stops.
  # If a task runs out of memory, only the task ends, not the whole service.
  cat > /etc/systemd/system/airflow@.service << EOF
[Unit]
Description=Airflow %i
Wants=network-online.target
After=network-online.target postgresql.service
StartLimitIntervalSec=0

[Service]
User=$RUN_AS
WorkingDirectory=$PROJECT
EnvironmentFile=$SETTINGS/airflow.env
EnvironmentFile=$SECRETS
ExecStart=$PROJECT/airflow/.venv/bin/airflow %i
Restart=always
RestartSec=10
OOMPolicy=continue

[Install]
WantedBy=multi-user.target
EOF
}

create_database() {
  local password
  password=$(sed -n 's/^DATABASE_PASSWORD=//p' "$SECRETS")
  systemctl enable --now postgresql
  # Through standard input, so that the password is not in the process list.
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q -d postgres << EOF
SELECT 'CREATE ROLE airflow LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'airflow') \gexec
ALTER ROLE airflow PASSWORD '$password';
SELECT 'CREATE DATABASE airflow OWNER airflow' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'airflow') \gexec
EOF
}

start_airflow() {
  systemctl daemon-reload
  # Same user, folder and settings as the services.
  systemd-run --wait --collect --quiet --uid="$RUN_AS" --working-directory="$PROJECT" \
    --property=EnvironmentFile="$SETTINGS/airflow.env" --property=EnvironmentFile="$SECRETS" \
    "$PROJECT/airflow/.venv/bin/airflow" db migrate
  systemctl enable "${SERVICES[@]}"
  systemctl restart "${SERVICES[@]}"
}

main() {
  : "${COMMIT:?}" "${BUCKET:?}" "${REGION:?}"
  cd /
  add_swap
  install_packages
  install_uv
  install_project
  write_secrets
  write_settings
  create_database
  start_airflow
  echo "airflow: set up at $COMMIT"
}

main
