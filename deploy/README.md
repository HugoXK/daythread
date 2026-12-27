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

## Hosted OAuth callbacks

For a browser on another machine, set `DAYTHREAD_UI_ORIGIN` alongside
`DAYTHREAD_UI_PROXY_KEY` and restart the API. Use the exact public HTTPS
origin without a path or trailing slash. Include a non-default port if used.
Keep the hostname in `api.allowed_hosts`. Only one API process should serve
this origin. Pending authorizations are in memory and expire after five
minutes or on restart.

```bash
export DAYTHREAD_UI_ORIGIN=https://daythread.example.com
dt config set oauth.google.client_id YOUR_WEB_CLIENT_ID
```

Use the same Daythread home as the API. For a confidential client, supply
the secret through stdin to `dt connector secret set google` in a private
session. See [vault setup](../docs/CLI.md#oauth-client-secrets). In Compose,
set the environment before recreating the API and run configuration
commands inside the API container.

1. Open Connections over the authenticated proxy. Copy each connector's
   callback URL into the provider's web client registration. Google Calendar
   uses `https://daythread.example.com/ui/oauth/callback/google.calendar`.
   Gmail needs its own entry ending in `google.gmail`.
2. Keep proxy authentication enabled on callbacks. Preserve the exact Host
   including any non-default port and overwrite X-Forwarded-Proto with HTTPS.
   The sample Nginx site omits callback access logs. Configure any CDN,
   load balancer and tracing system to omit query strings as well.
3. Choose **Authorize in browser**, check the requested permissions, then
   **Continue to provider**. Finish in the same browser and use **Sync now**.
   A new attempt supersedes the previous one for that connector.
4. To disable web authorization, unset the origin and restart the API.
   Existing tokens remain in the encrypted vault. Disconnect clears the
   local token but keeps imported items. Revoke provider access separately.

Hosted login uses built-in provider endpoints. Custom endpoints and native
desktop clients can still use the local CLI consent flow. No callback port
needs to be exposed.

## Docker Compose

```bash
export DAYTHREAD_RELAY_TOKEN="$(openssl rand -base64 32)"
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml exec api dt serve --print-token
```

Service startup omits the API credential and any supplied relay credential.
Run the token command only in a private terminal. Rotate credentials if
previous deployments sent them to shared logs.

The API is published on `127.0.0.1:8765`; the relay on `127.0.0.1:8788`;
Prometheus on `127.0.0.1:9090`. Volumes hold the SQLite database, master key,
backups, and relay bundles. Import `grafana/daythread.json` for a starter
dashboard.

## Local inference with Docker

For CPU inference, use a trusted, instruction-tuned GGUF file outside the
build context. Verify its checksum and license first. Ensure the model is
readable by the container user, including on rootless Docker. Grant read
access to that user without sharing private model files broadly. Keep the relay token
and proxy key configured as above. Run from the repository root with Docker
Compose v2.17 or newer.

```bash
export DAYTHREAD_GGUF=/absolute/path/to/model.gguf
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.llama.yml up -d --build api llama
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.llama.yml logs --tail 30 llama
```

The optional service shares the API network namespace, binds only to
127.0.0.1:8080, and mounts one read-only model file. It has no Daythread
data mount. Use only trusted runtime images. Keep the same two Compose
files when recreating the API so the model follows the new namespace.

After model loading finishes, open **Ask → Local model setup**, choose
**llama.cpp**, check the connection and select **workspace-chat**. Send
a short prompt in Ask. Slow CPUs may need a larger
`model.local.timeout_seconds`. This configuration uses one inference slot
with a 4096-token context. To disable inference, first switch to echo in
Ask, then stop the llama service using the same Compose files.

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

To include real inference in the browser test, start a disposable llama.cpp
server with one model on loopback and set `SMOKE_LLAMA_PORT` to its port.
The test sends an arithmetic question, checks for 42, switches back to echo
and runs the regular fixture tests. Use a model that can answer simple math.
