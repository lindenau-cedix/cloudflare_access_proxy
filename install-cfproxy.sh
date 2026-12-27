#!/usr/bin/env bash
# Install cfproxy on this machine as a systemd service.
#
# It lays down what the README describes:
#   - a system user that runs the proxy and owns nothing else,
#   - /etc/cfproxy.env with the credentials, readable only by that user,
#   - /etc/cfproxy/routes.json with the routes and no secret in them,
#   - a unit that reads the env file and points at the routes file.
#
# The two mistakes this avoids, both of which happened on the first machine:
#   - /etc/cfproxy.env was also passed as the -config file, so the proxy
#     refused to parse it as JSON;
#   - the env file was not readable by the user the unit runs as, so
#     systemd failed to load it with "Permission denied". systemd reads
#     EnvironmentFile= as the User= of the unit, not as root.
#
# Usage:
#   sudo bash install-cfproxy.sh --client-id ID --client-secret SECRET \
#        --upstream https://app.example.com
#
#   sudo bash install-cfproxy.sh --client-id ID --client-secret SECRET \
#        --route 127.0.0.1:8080=https://a.example.com \
#        --route 127.0.0.1:8081=https://b.example.com
#
#   sudo bash install-cfproxy.sh --routes-file routes.json
#
# With --routes-file the credentials may sit in the file itself
# (client_id / client_secret) or be named by client_id_env /
# client_secret_env. Both are moved into the env file, so the JSON that
# the proxy reads never holds a secret.
#
# The service token can also come from the environment:
#   CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... sudo bash install-cfproxy.sh ...
#
# Run as root:  sudo bash install-cfproxy.sh

set -euo pipefail

BIN=${BIN:-/usr/local/bin/cfproxy}
ENV_FILE=${ENV_FILE:-/etc/cfproxy.env}
CONF_DIR=${CONF_DIR:-/etc/cfproxy}
ROUTES=${ROUTES:-${CONF_DIR}/routes.json}
UNIT=${UNIT:-/etc/systemd/system/cf_proxy.service}
SERVICE=${SERVICE:-cf_proxy.service}
PROXY_USER=${PROXY_USER:-cfproxy}
# Set RUN_SYSTEMD=0 to only write the files (used by the test suite).
RUN_SYSTEMD=${RUN_SYSTEMD:-1}

CLIENT_ID=${CF_ACCESS_CLIENT_ID:-}
CLIENT_SECRET=${CF_ACCESS_CLIENT_SECRET:-}
ROUTES_FILE=
LISTEN=${CFPROXY_LISTEN:-127.0.0.1:8080}
UPSTREAM=${CFPROXY_UPSTREAM:-}
declare -a ROUTE_FLAGS=()

die() {
	echo "$*" >&2
	exit 1
}

usage() {
	sed -n '2,/^set -euo/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -euo/d'
}

while [[ $# -gt 0 ]]; do
	case $1 in
	--client-id) CLIENT_ID=$2; shift 2 ;;
	--client-secret) CLIENT_SECRET=$2; shift 2 ;;
	--routes-file) ROUTES_FILE=$2; shift 2 ;;
	--upstream) UPSTREAM=$2; shift 2 ;;
	--listen) LISTEN=$2; shift 2 ;;
	--route) ROUTE_FLAGS+=("$2"); shift 2 ;;
	--binary) BIN_SRC=$2; shift 2 ;;
	-h|--help) usage; exit 0 ;;
	*) die "unknown argument: $1 (try --help)" ;;
	esac
done

command -v jq >/dev/null || die "jq is not installed"
command -v install >/dev/null || die "install is not installed"

# ------------------------------------------------------------- the proxy user
if ! id "$PROXY_USER" >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin "$PROXY_USER" ||
		die "could not create the user $PROXY_USER"
	echo "created the user $PROXY_USER"
fi
PROXY_GROUP=$(id -gn "$PROXY_USER")

if [[ $EUID -ne 0 ]]; then
	if [[ $RUN_SYSTEMD == 1 ]]; then
		die "run as root: sudo bash install-cfproxy.sh ..."
	fi
	echo "not running as root: keeping the current ownership"
	OWN=()
	ROOT_OWN=()
else
	OWN=(-o "$PROXY_USER" -g "$PROXY_GROUP")
	ROOT_OWN=(-o root -g root)
fi

# ---------------------------------------------------------------- the binary
# Take the binary from --binary, else build the sources next to this script,
# else use the one that sits next to it.
if [[ -n ${BIN_SRC:-} ]]; then
	[[ -x $BIN_SRC ]] || die "$BIN_SRC is not executable"
	install -m 755 "$BIN_SRC" "$BIN"
	echo "installed $BIN from $BIN_SRC"
elif command -v go >/dev/null && [[ -f $PWD/main.go ]]; then
	go build -o "$BIN" . || die "go build failed"
	echo "built $BIN from the sources in $PWD"
elif [[ -x $PWD/cfproxy ]]; then
	install -m 755 "$PWD/cfproxy" "$BIN"
	echo "installed $BIN from $PWD/cfproxy"
else
	die "no binary: pass --binary PATH, or run this from the source tree"
fi
[[ -x $BIN ]] || die "$BIN is missing"

# ------------------------------------------------------------------ the routes
# Everything the proxy needs is collected here first: the routes as they
# should end up in the JSON, and the credentials as they should end up in
# the env file.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# resolve prints the value of a credential: the literal one if the route has
# it, else the variable it names if that variable is set, else the name
# itself when it cannot be a variable name at all (a Client ID ends in
# .access, a Client Secret is a long hex string).
resolve() {
	local literal=$1 env_ref=$2 what=$3 value=
	if [[ -n $literal ]]; then
		printf '%s' "$literal"
		return
	fi
	if [[ -z $env_ref ]]; then
		die "route $what: no credential"
	fi
	value=$(printenv "$env_ref" 2>/dev/null || true)
	if [[ -n $value ]]; then
		printf '%s' "$value"
		return
	fi
	if [[ $env_ref =~ ^[A-Z][A-Z0-9_]*$ && ! $env_ref =~ ^[0-9a-fA-F]{16,}$ ]]; then
		die "route $what: $env_ref is not set in the environment"
	fi
	printf '%s' "$env_ref"
}

declare -a OUT_ROUTES=()
declare -a PAIRS=()

add_route() {
	local listen=$1 upstream=$2 cid=$3 cs=$4
	OUT_ROUTES+=("$(jq -nc --arg l "$listen" --arg u "$upstream" '{listen: $l, upstream: $u}')")
	PAIRS+=("$cid"$'\x1f'"$cs")
}

if [[ -n $ROUTES_FILE ]]; then
	[[ -f $ROUTES_FILE ]] || die "$ROUTES_FILE does not exist"
	jq -e '.routes | type == "array" and length > 0' "$ROUTES_FILE" >/dev/null ||
		die "$ROUTES_FILE has no routes"
	n=$(jq '.routes | length' "$ROUTES_FILE")
	for ((i = 0; i < n; i++)); do
		rl=$(jq -r --argjson i "$i" '.routes[$i].listen // "" | strings | gsub("^\\s+|\\s+$";"")' "$ROUTES_FILE")
		ru=$(jq -r --argjson i "$i" '.routes[$i].upstream // "" | strings | gsub("^\\s+|\\s+$";"")' "$ROUTES_FILE")
		[[ -n $rl ]] || die "route $((i + 1)): no listen address"
		[[ -n $ru ]] || die "route $((i + 1)): no upstream"
		cid=$(resolve \
			"$(jq -r --argjson i "$i" '.routes[$i].client_id // "" | strings' "$ROUTES_FILE")" \
			"$(jq -r --argjson i "$i" '.routes[$i].client_id_env // "" | strings' "$ROUTES_FILE")" \
			"$((i + 1)) client id")
		cs=$(resolve \
			"$(jq -r --argjson i "$i" '.routes[$i].client_secret // "" | strings' "$ROUTES_FILE")" \
			"$(jq -r --argjson i "$i" '.routes[$i].client_secret_env // "" | strings' "$ROUTES_FILE")" \
			"$((i + 1)) client secret")
		add_route "$rl" "$ru" "$cid" "$cs"
	done
else
	if [[ -n $UPSTREAM ]]; then
		add_route "$LISTEN" "$UPSTREAM" "$CLIENT_ID" "$CLIENT_SECRET"
	fi
	for spec in ${ROUTE_FLAGS+"${ROUTE_FLAGS[@]}"}; do
		[[ $spec == *=* ]] || die "--route wants LISTEN=UPSTREAM, got $spec"
		rl=${spec%%=*}
		ru=${spec#*=}
		add_route "$rl" "$ru" "$CLIENT_ID" "$CLIENT_SECRET"
	done
	if [[ ${#OUT_ROUTES[@]} -eq 0 ]]; then
		die "no routes: pass --upstream, --route or --routes-file"
	fi
	if [[ -z $CLIENT_ID || -z $CLIENT_SECRET ]]; then
		die "--client-id and --client-secret are needed (or set CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET)"
	fi
fi

# ------------------------------------------------------- the credentials file
# One token for every route gets the two default names, so the routes file
# needs no credential fields at all. More than one token gets a name per
# route, and the routes file names them.
distinct=$(printf '%s\n' "${PAIRS[@]}" | sort -u | wc -l)
: >"$work/env"
if [[ $distinct -eq 1 ]]; then
	first=${PAIRS[0]}
	printf 'CF_ACCESS_CLIENT_ID=%s\n' "${first%%$'\x1f'*}" >>"$work/env"
	printf 'CF_ACCESS_CLIENT_SECRET=%s\n' "${first#*$'\x1f'}" >>"$work/env"
else
	for i in "${!PAIRS[@]}"; do
		p=${PAIRS[$i]}
		printf 'ROUTE%d_CLIENT_ID=%s\n' "$((i + 1))" "${p%%$'\x1f'*}" >>"$work/env"
		printf 'ROUTE%d_CLIENT_SECRET=%s\n' "$((i + 1))" "${p#*$'\x1f'}" >>"$work/env"
		out=$(printf '%s' "${OUT_ROUTES[$i]}" |
			jq -c --arg id "ROUTE$((i + 1))_CLIENT_ID" --arg sec "ROUTE$((i + 1))_CLIENT_SECRET" \
				'. + {client_id_env: $id, client_secret_env: $sec}')
		OUT_ROUTES[$i]=$out
	done
fi

printf '%s\n' "${OUT_ROUTES[@]}" >"$work/routes.jsonl"
jq -s '{routes: .}' "$work/routes.jsonl" >"$work/routes"

# ------------------------------------------------------------- write the files
install -d -m 700 "${OWN[@]}" "$CONF_DIR"
install -m 600 "${OWN[@]}" "$work/env" "$ENV_FILE"
install -m 600 "${OWN[@]}" "$work/routes" "$ROUTES"
echo "wrote $ENV_FILE"
echo "wrote $ROUTES"

cat >"$work/unit" <<EOF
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
install -m 644 "${ROOT_OWN[@]}" "$work/unit" "$UNIT"
echo "wrote $UNIT"

echo
echo "--- routes (no secrets) ---"
cat "$ROUTES"
echo "-------------------------"
echo
echo "--- credentials (masked) ---"
sed -E 's/^(CF_ACCESS_CLIENT_ID|ROUTE[0-9]+_CLIENT_ID)=.*/\1=***.access/; s/^(CF_ACCESS_CLIENT_SECRET|ROUTE[0-9]+_CLIENT_SECRET)=.*/\1=***/' "$ENV_FILE"
echo "--------------------------"
echo

if [[ $RUN_SYSTEMD != 1 ]]; then
	exit 0
fi

systemctl daemon-reload
systemctl reset-failed "$SERVICE" || true
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"
sleep 1
systemctl --no-pager --lines=20 status "$SERVICE" || true

echo
echo "--- token check ---"
runuser -u "$PROXY_USER" -- "$BIN" -check -config "$ROUTES" || true
