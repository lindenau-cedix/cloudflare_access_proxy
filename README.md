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

The local port speaks plain HTTP even when the upstream is HTTPS.

## Security

- The local port has no authentication; that is the point. It binds to loopback, and with any other address the proxy logs a warning at startup. Anyone who can reach the port gets the service.
- The secret is read from the environment and is never logged or put on the command line. If it lives in an `EnvironmentFile`, make that file readable only by the user running the proxy.
- The proxy adds no credentials for the origin itself. If the origin requires its own token, callers still have to send it.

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
