#!/bin/bash
# Start SPIRE in containers, read its Workload API as the workload with the library's own client,
# verify what it issues with the library, check that what up.sh wrote is for its user alone, and
# remove everything it made, whatever the checks say. Exits 1 if any check fails. Proven on SPIRE
# 1.16.0 with plain docker (no compose plugin needed); it takes about two minutes, most of it
# waiting for the next authority.
#
#   bash examples/spiffe/spire/check.sh
#
# The library's dependencies must be installed. It builds the library into dist and packs it, and
# installs the package with npm in a folder of its own, as an adopter does: client.mjs runs there,
# in a node container that shares the agent's processes, as the workload's user, with no network.
# verify.mjs runs from the library's source with tsx.
set -uo pipefail
# A name of its own, so a lab already up under up.sh's default name is left alone; it reaches
# verify.mjs's up.sh --rotate and the trap's up.sh --down. Authorities that live two minutes, so the
# run sees the server's next WIT authority published and then signing.
export SPIRE_LAB_NAME=${SPIRE_LAB_NAME:-wl-spire-check}
export SPIRE_CA_TTL=2m
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../../.." && pwd)
TSX="$ROOT/node_modules/.bin/tsx"
TSC="$ROOT/node_modules/.bin/tsc"
[ -x "$TSX" ] && [ -x "$TSC" ] || { echo "install the library's dependencies first: $TSX or $TSC is missing" >&2; exit 2; }
# Node 22, pinned by digest: the image the workload's side was proven on, and no other.
NODE_IMAGE=node:22.23.5-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee
# The user up.sh registers the workload under: the agent attests the client by it.
WORKLOAD_UID=1001
CLIENT="$SPIRE_LAB_NAME-client"
# The script runs without -e, so a folder that could not be made stops it here: an empty TMP would
# put the app at /app and give npm pack no folder to pack into.
TMP=$(mktemp -d) || exit 1
trap 'docker rm -f "$CLIENT" >/dev/null 2>&1; bash "$DIR/up.sh" --down >/dev/null; rm -rf "$TMP"' EXIT
# A folder up.sh makes itself, so the check below reads the modes up.sh gives, not mktemp's.
OUT="$TMP/lab"

# The workload's side, as an adopter installs it: the library packed from this tree, and what npm
# installs with it. The workload resolves no did:webvh, so it leaves out the library's optional
# dependency, which reads one. Made before the lab is up, so a build that fails starts nothing.
APP="$TMP/app"
mkdir -p "$APP"
(cd "$ROOT" && "$TSC" -p tsconfig.json && npm pack --silent --pack-destination "$TMP" >/dev/null) || { echo "the library did not build and pack" >&2; exit 1; }
echo '{ "private": true }' > "$APP/package.json"
(cd "$APP" && npm install --silent --omit=dev --omit=optional --no-audit --no-fund --no-package-lock "$TMP"/kya-os-mcp-*.tgz) || { echo "the packed library did not install" >&2; exit 1; }
cp "$DIR/client.mjs" "$APP/"
# The container's user reads what is copied in; it is the package and the script, nothing secret.
chmod -R a+rX "$APP"

bash "$DIR/up.sh" "$OUT" || exit 1

# The agent's socket is the client's one way out: no network, and the agent's processes shared, so
# the agent sees the client's process, and attests it by its user.
docker create --name "$CLIENT" --pid "container:$SPIRE_LAB_NAME-agent" --user "$WORKLOAD_UID:$WORKLOAD_UID" --network none \
  -v "$SPIRE_LAB_NAME-sockets:/run/spire/sockets" -e SPIFFE_ENDPOINT_SOCKET=unix:///run/spire/sockets/agent.sock \
  -w /app "$NODE_IMAGE" timeout 60 node client.mjs >/dev/null || exit 1
docker cp "$APP/." "$CLIENT:/app" >/dev/null || exit 1
docker start -a "$CLIENT"
client=$?
docker rm -f "$CLIENT" >/dev/null
# client.mjs exits 0, or 1 where a check failed; timeout's 124 is a process that did not end.
code=0
case "$client" in
  0 | 1) echo "ok   the workload's process ends by itself once its connections are closed" ;;
  124) echo "FAIL the workload's process ends by itself once its connections are closed: it was still running after 60 seconds" ;;
  *) echo "FAIL the workload's side runs to its end: it exited $client" ;;
esac
[ "$client" = 0 ] || code=1

(cd "$ROOT" && "$TSX" "$DIR/verify.mjs" "$OUT") || code=1

# What up.sh wrote holds each workload's private key: the folder it made, and every file in it,
# --rotate's among them, are its user's alone. POSIX find, so the check reads the same on Linux and macOS.
open=$(find "$OUT" \( -type d ! -perm 700 \) -o \( -type f ! -perm 600 \) | sed "s|^$OUT/*||; s|^$|.|" | sort | tr '\n' ' ')
if [ -z "$open" ]; then
  echo 'ok   the folder up.sh was given, and each file in it, are for its user alone: "0700 and 0600"'
else
  echo "FAIL the folder up.sh was given, and each file in it, are for its user alone: open to others: ${open% } (wanted \"0700 and 0600\")"
  code=1
fi
exit $code
