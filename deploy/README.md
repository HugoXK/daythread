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

By default the UI requires a loopback peer and local Host with no forwarding
headers. A Docker bridge counts as remote. For Docker UI or reverse proxy
access, configure a separate proxy key and restart the server. The key
authenticates the proxy to Daythread. Nginx still authenticates the user.
In this mode direct UI access is disabled and API token embedding is off.

Generate a key once, store it in the service secret manager, and set
`DAYTHREAD_UI_PROXY_KEY` in the server environment (or the Compose shell).
Install the same key on the proxy. Run these commands without shell tracing
and keep the generated file out of source control and logs.

```bash
export DAYTHREAD_UI_PROXY_KEY="$(openssl rand -hex 32)"
printf 'proxy_set_header X-Daythread-Proxy-Key "%s";\n' "$DAYTHREAD_UI_PROXY_KEY" |
  sudo sh -c 'umask 077 && cat > /etc/nginx/daythread-proxy-key.conf'
```

Keep the upstream on loopback or a private protected connection. Never
forward a browser-supplied key. A proxy that rewrites the Host to localhost
and strips forwarding headers looks identical to a local client without the
key configured. Rotate both copies together and reload both services.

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

## Local HTTPS acceptance check

From the repository root run `python -m tests.smoke_operator` with Python
Playwright, Chromium, OpenSSL and Nginx installed. Set `NGINX_BIN` and
`CHROMIUM_BIN` to override the executable paths. This optional check starts
temporary loopback services and uses a disposable certificate and credentials.
It verifies anonymous access denial, an authorized mobile session, stale fact
edits, follow-up questions and clearing history with a local model fixture,
reviewed task drafts, calendar creation, rescheduling and cancellation, commitment completion,
approval targeting, rejection and run ledgers. It never needs a production URL
or a paid provider key.
