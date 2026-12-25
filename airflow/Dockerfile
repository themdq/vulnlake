# Airflow and the project, each in its own environment. Build through airflow/compose.yml.
FROM python:3.14-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_NO_CACHE=1
# The compiler is for mmh3, a PyIceberg dependency without a wheel for Python 3.14.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential
WORKDIR /srv/vulnlake
COPY airflow/pyproject.toml airflow/uv.lock airflow/
RUN uv sync --directory airflow --locked --no-default-groups
COPY .python-version pyproject.toml uv.lock ./
RUN uv sync --locked --no-default-groups --no-install-project
COPY src src
RUN uv sync --locked --no-default-groups

FROM python:3.14-slim
# git reads the KEV and CVE histories.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home airflow \
    && install -d -o airflow -g airflow /srv/vulnlake /srv/vulnlake/data \
        /home/airflow/airflow /home/airflow/airflow/logs
WORKDIR /srv/vulnlake
COPY --from=build --chown=airflow /srv/vulnlake ./
COPY --chown=airflow config config
COPY --chown=airflow dbt dbt
COPY --chown=airflow airflow/dags airflow/dags
USER airflow
ENV AIRFLOW_HOME=/home/airflow/airflow PATH=/srv/vulnlake/airflow/.venv/bin:$PATH
