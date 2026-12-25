# Airflow on a shared server

`compose.yml` runs the daily DAG in containers, next to other sites. It keeps its own local lake in a Docker volume, so it needs no AWS account and never writes to the AWS lake. For the AWS server, see `infra/README.md`.

- **Reach:** the UI listens on the server's 127.0.0.1:8080 only. Nothing else is published.
- **Memory:** every container has a limit. If the server runs out, these containers go before the others.
- **Schedule:** 15:30 UTC every day. The first run starts at once and builds the lake from the public sources.

## Set up or update
The code reaches the server over SSH, from the commit you are on:

```
git archive HEAD | ssh SERVER 'mkdir -p ~/vulnlake && tar -x -C ~/vulnlake'
ssh SERVER 'cd ~/vulnlake && airflow/make_secrets.sh && docker compose -f airflow/compose.yml up -d --build'
```

Not during a run: a restart of the scheduler ends the task that is running. `make_secrets.sh` keeps secrets that exist.

## Log in
```
ssh -N -L 8080:127.0.0.1:8080 SERVER
```

Then open http://localhost:8080 as `admin`. The password is on the server, in `~/vulnlake/airflow/secrets/ui-passwords.json`.

## Stop
`docker compose -f airflow/compose.yml down` keeps the lake and the run history. With `-v` it deletes both.
