# Airflow on a shared server

`compose.yml` runs the daily DAG in containers, next to other sites. It keeps its own local lake in a Docker volume, so it needs no AWS account and never writes to the AWS lake. For the AWS server, see `infra/README.md`.

- **Reach:** the UI listens on the server's 127.0.0.1:8080 only. Nothing else is published.
- **Memory:** every container has a limit. If the server runs out, these containers go before the others.
- **Build:** DuckDB may use 1200 MB and puts the rest on disk, up to about 7 GB in the lake volume while it runs. On 2026-12-25 a build of the full lake took about 2 GB in a 2.5 GB limit, with 500 MB of that set aside for Airflow. Without this limit it was killed. To change it, add `VULNLAKE_DUCKDB_MEMORY=...` to `airflow/secrets/airflow.env`.
- **Failures:** a source that cannot be fetched does not hold back the others. If one cannot be loaded, nothing is built, so the results keep their last date. Fix the load before you run `build` by hand.
- **Schedule:** 15:30 UTC every day. The first run starts at once and builds the lake from the public sources.

## Set up or update
The code reaches the server over SSH, from the commit you are on:

```
git archive HEAD | ssh SERVER 'mkdir -p ~/vulnlake && cd ~/vulnlake && rm -rf src dbt config airflow/dags && tar -x'
ssh SERVER 'cd ~/vulnlake && airflow/make_secrets.sh && docker compose -f airflow/compose.yml up -d --build'
```

Not during a run: a restart of the scheduler ends the task that is running. The old code is removed first, because `tar` would keep files that git no longer has, such as a renamed DAG. `make_secrets.sh` keeps secrets that exist.

## Log in
Inside the tailnet, once per server (it survives a restart):

```
sudo tailscale serve --bg --http=8080 http://127.0.0.1:8080
```

Then open `http://SERVER.TAILNET.ts.net:8080`, by name and not by IP address. Plain HTTP is fine here, because Tailscale encrypts the traffic. Undo it with `sudo tailscale serve --http=8080 off`.

Without Tailscale, use a tunnel, `ssh -N -L 8080:127.0.0.1:8080 SERVER`, and open http://localhost:8080.

Log in as `admin`. The password is on the server, in `~/vulnlake/airflow/secrets/ui-passwords.json`.

## Health
`docker compose -f airflow/compose.yml ps` shows `api-server` as unhealthy if the scheduler or the DAG processor stops answering. Docker does not restart it for that.

## Clean up
Task logs are kept for ever, and each update leaves the old image behind. Now and then:

```
docker compose -f airflow/compose.yml exec scheduler find /home/airflow/airflow/logs -type f -mtime +30 -delete
docker image prune
```

`docker image prune` covers every site on the server, but removes only images without a name that nothing uses.

## Stop
`docker compose -f airflow/compose.yml down` keeps the lake and the run history. With `-v` it deletes both.
