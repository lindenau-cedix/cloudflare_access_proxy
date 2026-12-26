#!/usr/bin/env bash
# Repair the cfproxy systemd deployment.
#
# What was broken:
#   /etc/cfproxy.env was used for two different things at once -- as the
#   systemd EnvironmentFile (CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET)
#   and as the -config argument, which the proxy insists must be JSON.
#   The file was finally rewritten in env format, so the proxy now dies with
#       parse config /etc/cfproxy.env: invalid character 'C' ...
#   and, earlier, with
#       cf_proxy.service: Failed to load environment files: Permission denied
#   because systemd reads EnvironmentFile= as the User= of the unit and the
#   file was not readable by cfproxy.
#
# What this does:
#   1. finds a usable routes file (JSON) among the candidates,
#   2. splits it into a routes file and an env file, moving every credential
#      into the env file so no secret lives in the JSON,
#   3. rewrites the unit to use both files the way the proxy expects,
#   4. restarts the service and runs -check to confirm the token works.
#
# Run as root:  sudo bash fix-cfproxy.sh

set -euo pipefail

BIN=${BIN:-/usr/local/bin/cfproxy}
ENV_FILE=${ENV_FILE:-/etc/cfproxy.env}
ENV_BACKUP=${ENV_BACKUP:-${ENV_FILE}.bak}
CONF_DIR=${CONF_DIR:-/etc/cfproxy}
ROUTES=${ROUTES:-${CONF_DIR}/routes.json}
UNIT=${UNIT:-/etc/systemd/system/cf_proxy.service}
SERVICE=${SERVICE:-cf_proxy.service}
PROXY_USER=${PROXY_USER:-cfproxy}
# Set RUN_SYSTEMD=0 to only write the files (used by the test suite).
RUN_SYSTEMD=${RUN_SYSTEMD:-1}

PROXY_GROUP=$(id -gn "$PROXY_USER")

die() {
	echo "$*" >&2
	exit 1
}

for cmd in jq python3 install; do
	command -v "$cmd" >/dev/null || die "$cmd is not installed"
done
[[ -x $BIN ]] || die "$BIN is missing"
id "$PROXY_USER" >/dev/null 2>&1 || die "user $PROXY_USER does not exist"

# ---------------------------------------------------------------- find routes
# A usable routes file is JSON with a non-empty "routes" array.
src=
for candidate in "$ROUTES" "$ENV_BACKUP" "$ENV_FILE"; do
	[[ -f $candidate ]] || continue
	if jq -e '.routes | type == "array" and length > 0' "$candidate" >/dev/null 2>&1; then
		src=$candidate
		break
	fi
done
[[ -n $src ]] || die "no JSON routes file found (tried $ROUTES, $ENV_BACKUP, $ENV_FILE)"
echo "using routes from $src"

# The env file (if it holds KEY=value lines) is the source of truth for the
# credentials: it was written from the routes file in the first place.
env_tmp=$(mktemp)
norm_py=$(mktemp)
norm=$(mktemp)
trap 'rm -f "$env_tmp" "$norm_py" "$norm"' EXIT

if [[ -f $ENV_FILE ]]; then
	grep -E '^[A-Za-z_][A-Za-z0-9_]*=' "$ENV_FILE" >"$env_tmp" || true
fi

# ------------------------------------------------------------- split the file
# Turns the routes JSON into (a) a routes file without credentials and
# (b) a list of NAME=value assignments for the env file.
cat >"$norm_py" <<'PYEOF'
import json
import os
import re
import sys

routes_path, env_path = sys.argv[1], sys.argv[2]

with open(routes_path, encoding="utf-8") as fh:
    doc = json.load(fh)

routes = doc.get("routes")
if not isinstance(routes, list) or not routes:
    sys.exit(f"{routes_path}: no routes")

env = {}
if os.path.exists(env_path):
    with open(env_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            env[name.strip()] = value.strip().strip('"').strip("'")

ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


def resolve(field, env_field, literal, env_ref):
    """Return the credential value for a route.

    A value in client_id_env that is spelled like an environment variable
    names one; anything else -- a client id ending in .access, a hex secret --
    is the value itself.
    """
    if literal:
        return literal, "literal"
    if not env_ref:
        return "", "none"
    if ENV_NAME.match(env_ref):
        value = env.get(env_ref, "")
        if not value:
            sys.exit(
                f"route {env_ref!r} refers to environment variable {env_ref}, "
                f"but {env_path} has no value for it"
            )
        return value, "env"
    return env_ref, "literal"


out_routes = []
pairs = []
for i, route in enumerate(routes, start=1):
    listen = str(route.get("listen", "")).strip()
    upstream = str(route.get("upstream", "")).strip()
    if not listen:
        sys.exit(f"route {i}: no listen address")
    if not upstream:
        sys.exit(f"route {i}: no upstream")

    cid, cid_kind = resolve("client_id", "client_id_env",
                            route.get("client_id"), route.get("client_id_env"))
    secret, secret_kind = resolve("client_secret", "client_secret_env",
                                   route.get("client_secret"), route.get("client_secret_env"))
    if not cid:
        sys.exit(f"route {i}: no client id")
    if not secret:
        sys.exit(f"route {i}: no client secret")

    pairs.append((cid, secret))
    out_routes.append({
        "listen": listen,
        "upstream": upstream,
        "_cid_kind": cid_kind,
        "_secret_kind": secret_kind,
    })

distinct = {p for p in pairs}
assignments = {}
if len(distinct) == 1:
    # One token for every route: the proxy falls back to these two names.
    assignments["CF_ACCESS_CLIENT_ID"] = pairs[0][0]
    assignments["CF_ACCESS_CLIENT_SECRET"] = pairs[0][1]
else:
    for i, (cid, secret) in enumerate(pairs, start=1):
        assignments[f"ROUTE{i}_CLIENT_ID"] = cid
        assignments[f"ROUTE{i}_CLIENT_SECRET"] = secret

# Rewrite the routes for the env file.
for i, route in enumerate(out_routes):
    if len(distinct) > 1:
        route["client_id_env"] = f"ROUTE{i + 1}_CLIENT_ID"
        route["client_secret_env"] = f"ROUTE{i + 1}_CLIENT_SECRET"
    route.pop("_cid_kind")
    route.pop("_secret_kind")

json.dump({"routes": out_routes}, sys.stdout, indent=2)
sys.stdout.write("\n")
for name, value in assignments.items():
    print(f"{name}={value}", file=sys.stderr)
PYEOF

if ! python3 -I "$norm_py" "$src" "$env_tmp" >"$norm.routes" 2>"$norm.env"; then
	echo "--- the normalizer failed ---" >&2
	cat "$norm.env" >&2
	exit 1
fi

echo
echo "--- credentials found (masked) ---"
sed -E 's/^(CF_ACCESS_CLIENT_ID|ROUTE[0-9]+_CLIENT_ID)=.*/\1=***.access/; s/^(CF_ACCESS_CLIENT_SECRET|ROUTE[0-9]+_CLIENT_SECRET)=.*/\1=***/' "$norm.env"
echo "-----------------------------"
echo

# ------------------------------------------------------------- write the files
# Ownership only matters when the script runs as root, which is how it is meant
# to be run; the test suite runs it unprivileged.
if [[ $EUID -eq 0 ]]; then
	OWN=(-o "$PROXY_USER" -g "$PROXY_GROUP")
	ROOT_OWN=(-o root -g root)
else
	OWN=()
	ROOT_OWN=()
	echo "not running as root: keeping the current ownership"
fi

mkdir -p "$CONF_DIR"
if [[ $EUID -eq 0 ]]; then
	chown "$PROXY_USER":"$PROXY_GROUP" "$CONF_DIR"
fi
chmod 700 "$CONF_DIR"

# The env file must be readable by the user the unit runs as: systemd reads
# EnvironmentFile= with the User= of the unit, not as root.
if [[ -f $ENV_FILE ]]; then
	cp -p "$ENV_FILE" "$ENV_FILE.pre-fix"
	chmod 600 "$ENV_FILE.pre-fix"
fi
install -m 600 "${OWN[@]}" "$norm.env" "$ENV_FILE"
echo "wrote $ENV_FILE"

install -m 600 "${OWN[@]}" "$norm.routes" "$ROUTES"
echo "wrote $ROUTES"

# --------------------------------------------------------------- write the unit
cat >"$UNIT.new" <<EOF
[Unit]
Description=Cloudflare Access proxy
After=network-online.target
# A broken config must not trip the default 5-starts-per-10s limit and leave
# the unit stuck in 'failed'.
StartLimitIntervalSec=60

[Service]
User=$PROXY_USER
Group=$PROXY_GROUP
EnvironmentFile=$ENV_FILE
ExecStart=$BIN -config $ROUTES
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
install -m 644 "${ROOT_OWN[@]}" "$UNIT.new" "$UNIT"
rm -f "$UNIT.new"
echo "wrote $UNIT"

echo
echo "--- routes (secret masked) ---"
cat "$ROUTES"
echo "---------------------------"
echo

if [[ $RUN_SYSTEMD != 1 ]]; then
	exit 0
fi

systemctl daemon-reload
systemctl reset-failed "$SERVICE" || true
systemctl restart "$SERVICE"
sleep 1
systemctl --no-pager --lines=20 status "$SERVICE" || true

echo
echo "--- token check ---"
runuser -u "$PROXY_USER" -- "$BIN" -check -config "$ROUTES" || true
