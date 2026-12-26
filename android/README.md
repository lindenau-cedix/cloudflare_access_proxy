# CF Proxy for Android

The same proxy as the Go program in the parent directory, as an app: it exposes services behind Cloudflare Access on local ports of the phone that need no authentication.

## What it does

- Listens on `127.0.0.1:<port>` for every route and forwards to the configured upstream with `CF-Access-Client-Id` and `CF-Access-Client-Secret`.
- Rewrites `Host`, strips caller-supplied Access headers, the `CF_Authorization` cookie and the `X-Forwarded-*` hints, and drops `Alt-Svc` from responses.
- Passes method, path, query, body, headers, status and redirects through unchanged, streams responses (server-sent events arrive one by one) and relays WebSocket upgrades.
- Runs as a foreground service with a notification that stops it.

## Using it

1. Add a route: local port, upstream URL, Client ID, Client Secret.
2. Start. Anything on the phone that talks to `http://127.0.0.1:<port>` reaches the protected origin.
3. **Check** on a route sends one request with its token and reports the status, whether the answer came from the Cloudflare edge (`cf-ray`), and a verdict that tells a refused token from an origin refusal.
4. Import and Export read and write the same `routes.json` the Go program uses, so the server's config can be reused.

## Differences from the Go program

| Go | Android |
|---|---|
| Credentials from environment variables | Credentials belong to the route and are kept on the device, encrypted with a key in the Android keystore |
| `client_id_env` / `client_secret_env` | Not available: an imported config that names them is refused |
| Flags on the command line | Routes are edited, imported and exported on the screen |
| `-check` prints a report and exits with status 1 | Check shows the report in a dialog |
| `-log-requests` to stdout | A switch; the log is on the screen |
| Warns about a listen address that is not loopback | Refuses anything but loopback |
| systemd unit | Foreground service |

Export writes the Client Secrets in plain text. The file is for moving a configuration to the Go program or to another device, not for sharing.

## Build

    cd android
    ./gradlew :app:assembleDebug      # app/build/outputs/apk/debug/app-debug.apk
    ./gradlew :app:testDebugUnitTest  # unit tests, no device needed

Needs a JDK 17 and an Android SDK with platform 34 and build-tools 34.

The tests run on the JVM against stand-in servers on loopback: a mock edge that answers like a refused service token, like a login redirect and like a passing request; an origin with streaming, chunked, close-delimited, WebSocket and 1 MiB answers; and an upstream whose pooled connection goes stale. The HTTPS path was checked once against a real origin; the permanent tests use plain-HTTP stand-ins.

## Not verified on a device

The app builds and its proxy core is tested, but it has not been installed on a phone yet. The foreground-service notification, the keystore-backed secret storage and the file pickers are compile-checked only.
