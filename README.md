# cfproxy

Exposes one or more services that sit behind Cloudflare Access on local ports that need no authentication.

Every request the proxy forwards carries the Access service-token headers (`CF-Access-Client-Id` and `CF-Access-Client-Secret`). A browser, CLI or app on this machine talks to `http://127.0.0.1:8080` and reaches the protected origin without logging in.

## Cloudflare side

1. Create a service token: Zero Trust → Access controls → Service credentials → Service Tokens. Keep the Client ID and the Client Secret. Tokens expire; the default duration is one year.
2. The Access application that protects the hostname needs a policy with the action **Service Auth** that includes the token. With any other action, Access sends callers to the identity-provider login page.

## Build

    go build -o cfproxy .

Go 1.22 or newer. No third-party dependencies.

## Run

    export CF_ACCESS_CLIENT_ID=xxxxxxxx.access
    export CF_ACCESS_CLIENT_SECRET=xxxxxxxx
    ./cfproxy -upstream https://app.example.com

    curl http://127.0.0.1:8080/

The credentials come from the environment, not from flags, so the secret stays out of the process list.

## Several servers on several ports

One process can serve any number of servers. Repeat `-route` as `LISTEN=UPSTREAM`:

    ./cfproxy -route 127.0.0.1:8080=https://a.example.com \
              -route 127.0.0.1:8081=https://b.example.com

For more than a couple, or when servers need different service tokens, use a JSON config:

    {
      "routes": [
        {"listen": "127.0.0.1:8080", "upstream": "https://a.example.com"},
        {"listen": "127.0.0.1:8081", "upstream": "https://b.example.com",
         "client_id_env": "B_CLIENT_ID", "client_secret_env": "B_CLIENT_SECRET"}
      ]
    }

    ./cfproxy -config routes.json

`routes.example.json` is a ready-to-copy starting point. Copy it to `routes.json`, which is gitignored because it may hold secrets.

- A route without credentials of its own uses `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`.
- `client_id_env` and `client_secret_env` name the environment variables to read for that route.
- `client_id` and `client_secret` hold the values directly. If the file is then readable by other users, the proxy warns at startup; `chmod 600` it.
- A token that was written into an `_env` field is used as it is, with a note in the log. A Client ID ends in `.access` and a Client Secret is a long hex string; neither can be the name of an environment variable, so there is nothing to look up. A name that *could* be a variable stays an error, so a typo is reported instead of being sent to Cloudflare as a token.
- `-route` flags are added to the routes from the config file.
- Unknown fields in the config are rejected, so a typo in a credential name does not pass silently.
- If any port cannot be bound, nothing starts: no listener is left behind.

`-upstream` / `-listen` cannot be combined with `-route` / `-config`; pick one form.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `-upstream` | required unless `-route` or `-config` is used | URL of the service behind Access. A bare host gets `https://`. A path is prefixed to every request path. Also `CFPROXY_UPSTREAM`. |
| `-listen` | `127.0.0.1:8080` | Local address for `-upstream`. Also `CFPROXY_LISTEN`. |
| `-route` | none | `LISTEN=UPSTREAM`, e.g. `127.0.0.1:8081=https://b.example.com`. Repeat for more servers. |
| `-config` | none | JSON file with routes. |
| `-log-requests` | off | One log line per request, prefixed with the listener. |
| `-response-header-timeout` | `0` | Give up on an upstream request whose response headers take longer than this. `0` means no limit. |
| `-check` | off | Send one request per route with its service token, report how it was answered, and exit. Exit status 1 when any token was refused or a route could not be reached. |
| `-check-path` | `/` | Path used by `-check`. |

### Checking the token

    ./cfproxy -check -upstream https://app.example.com

It prints the status, whether the answer came from Cloudflare (`cf-ray`) and a verdict that tells the usual failures apart. With several routes it prints one section per route and names the routes it refused:

- `403` or `401` with a Cloudflare error page: the Client ID or Secret is wrong, revoked or expired, or no policy admits the token. (With strict service token authentication, Access answers `401`/`403` instead of redirecting.)
- `302` to `cloudflareaccess.com`: the application has no Service Auth policy for this token.
- `401` with the origin's own body: Access let the request through and the origin refused it. The proxy adds no origin credentials.

## Android

`android/` holds the same proxy as an app. It exposes the protected services on local ports of the phone, keeps the routes on the device with the secrets encrypted, and reads and writes the same `routes.json`. See [android/README.md](android/README.md).

## What the proxy does to a request

- Adds `CF-Access-Client-Id` and `CF-Access-Client-Secret`.
- Rewrites `Host` to the upstream host, which is what the edge expects.
- Drops what a local caller might have sent to interfere: `CF-Access-Client-Id`, `CF-Access-Client-Secret`, `Cf-Access-Jwt-Assertion`, `Cf-Access-Authenticated-User-Email`, the `CF_Authorization` cookie, and `X-Forwarded-For` / `X-Forwarded-Host` / `X-Forwarded-Proto` / `Forwarded`.
- Drops `Alt-Svc` from responses, so clients are not steered to the edge's own endpoints, which they cannot reach without the token.
- Passes everything else through unchanged: method, path, query, body, headers, status, redirects (never followed), streaming responses and WebSocket upgrades.
- Carries a WebSocket handshake over to the upstream as such: `Connection: Upgrade` and `Upgrade: <protocol>` reach the edge, and the `101` comes back with them. A request that asks for no switch gets none, so ordinary requests keep the upstream's connection pool.

The local port speaks plain HTTP even when the upstream is HTTPS.

## WebSockets

The proxy forwards the handshake and then tunnels the connection byte for byte; it does not look inside the frames. When the handshake does not come back as a `101`, the answer is in who refused it:

- **The edge refused it.** An Access application whose destination is a Cloudflare Worker answers every upgrade request with `403 Forbidden` and an empty body, before it authenticates anyone; ordinary requests to the same application keep working. Point the Access application at the public hostname instead of the Worker to fix it ([Cloudflare docs issue](https://github.com/cloudflare/cloudflare-docs/issues/31885)). The zone must also have **WebSockets** switched on (Cloudflare dashboard, *Network* -> *WebSockets*).
- **Access refused the path.** A request to a path that another Access application covers — often `/api*` — is answered with Access's own error page (`403`, `Content-Type: text/html`, `Cf-Access-Domain` in the headers) even when the service token is valid. The service token has to be admitted by the policy of the application that covers that path.
- **The origin refused it.** An origin that wants a session cannot answer a handshake with a redirect to a login page, so it answers `403` instead, usually with an empty body. A service token gets the request past the edge, not past the origin's own login.

The three are told apart by the answer: an empty `403` is the edge or the origin, Access's error page names Access in the title and in the `Cf-Access-*` headers. The proxy logs the status of every request it forwards, so `-log-requests` shows what the upstream answered.

## Security

- The local port has no authentication; that is the point. It binds to loopback, and with any other address the proxy logs a warning at startup. Anyone who can reach the port gets the service.
- The secret is read from the environment and is never logged or put on the command line. If it lives in an `EnvironmentFile`, make that file readable only by the user running the proxy.
- The proxy adds no credentials for the origin itself. If the origin requires its own token, callers still have to send it.

## Install

`install-cfproxy.sh` puts the proxy on a machine as a systemd service: a system user that runs it, `/etc/cfproxy.env` with the credentials, `/etc/cfproxy/routes.json` with the routes and no secret in them, and a unit that reads the first and points at the second.

    sudo bash install-cfproxy.sh --client-id ID --client-secret SECRET \
        --upstream https://app.example.com

    sudo bash install-cfproxy.sh --client-id ID --client-secret SECRET \
        --route 127.0.0.1:8080=https://a.example.com \
        --route 127.0.0.1:8081=https://b.example.com

    sudo bash install-cfproxy.sh --routes-file routes.json

With `--routes-file` the credentials may sit in the file itself or be named by `client_id_env` / `client_secret_env`; they are moved into the env file, so the JSON the proxy reads never holds a secret. One token for every route gets the two default names; more than one gets a name per route.

The script also does what the README describes by hand, and gets two things right that are easy to get wrong: `/etc/cfproxy.env` is only ever the environment file and never the `-config` file, and it is owned by the user the unit runs as, because systemd reads `EnvironmentFile=` as the `User=` of the unit and not as root.

## systemd

    # /etc/systemd/system/cfproxy.service
    [Unit]
    Description=Cloudflare Access proxy
    After=network-online.target

    [Service]
    User=cfproxy
    EnvironmentFile=/etc/cfproxy.env
    ExecStart=/usr/local/bin/cfproxy -upstream https://app.example.com
    Restart=on-failure

    [Install]
    WantedBy=multi-user.target

`/etc/cfproxy.env` holds `CF_ACCESS_CLIENT_ID=...` and `CF_ACCESS_CLIENT_SECRET=...`; keep it `chmod 600`.

## Limits

- HTTP and HTTPS only. A raw TCP protocol (SSH, a database) cannot go through this proxy.
- The upstream connection is HTTP/1.1, because Go's HTTP/2 client refuses `Connection: Upgrade` and WebSocket upgrades would break.
- TLS to the edge is verified against the system roots; there is no switch to skip verification.
- The proxy does not follow redirects, so a login-page redirect reaches the caller as a `302` instead of turning into a `200` of HTML.

## Tests

    go test ./...

The tests run the proxy against a stand-in edge that answers like a rejected service token, like a non-Service-Auth policy, and like a passing request.
