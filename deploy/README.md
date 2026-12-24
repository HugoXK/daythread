# Deployment

The API and relay both bind loopback by default. The operator UI trusts local
access. Anyone who can load it can read workspace data and submit forms.
Host allowlisting and CSRF checks do not authenticate visitors.

For remote UI access, use TLS and authentication. The sample
`nginx/daythread.conf` redirects the root to `/ui`, requires HTTP Basic
authentication for the UI and its assets, and keeps the API, webhooks and
relay private. Use a private tunnel for API clients. Keep token embedding
off. Replace the example hostname and certificate paths, then create a
password file readable by the Nginx worker (Debian example, first setup only):

```bash
sudo htpasswd -cB /etc/nginx/daythread.htpasswd operator
sudo chown root:www-data /etc/nginx/daythread.htpasswd
sudo chmod 640 /etc/nginx/daythread.htpasswd
```

Set the allowed hosts in the same Daythread home as the running server:

```bash
dt config set api.allowed_hosts "daythread.example.com,127.0.0.1,localhost"
```

After installing the site configuration, run `sudo nginx -t` before reloading
Nginx. Verify that an anonymous GET to `/ui` returns 401 and `/v1/health`
returns 404 through the proxy. Check that no alternate public route reaches
port 8765. If external actions were frozen after failed authentication,
review proxy logs and client credentials before using `dt unfreeze` locally.

## Docker Compose

```bash
export DAYTHREAD_RELAY_TOKEN="$(openssl rand -base64 32)"
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml exec api dt serve --print-token
```

The API is published on `127.0.0.1:8765`; the relay on `127.0.0.1:8788`;
Prometheus on `127.0.0.1:9090`. Volumes hold the SQLite database, master key,
backups, and relay bundles. Import `grafana/daythread.json` for a starter
dashboard.

## systemd

Install `dt` into `/usr/local/bin`, then:

```bash
cp deploy/systemd/daythread-api.service ~/.config/systemd/user/
systemctl --user enable --now daythread-api.service
```

For the relay, create `~/.config/daythread/relay.env` with
`DAYTHREAD_RELAY_TOKEN=...` and enable `daythread-relay.service`.

## Backups

Use `dt backup` on a schedule, or snapshot the `/data` volume. Keep
`master.key` with the database: secrets and signed backups depend on it.
