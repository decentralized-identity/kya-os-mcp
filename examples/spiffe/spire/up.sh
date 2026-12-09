#!/bin/bash
# Start a SPIRE server and one agent in containers, register two workloads, and fetch their SVIDs.
# Proven on SPIRE 1.16.0 with plain docker (no compose plugin needed).
#
#   bash up.sh <out dir>            writes jwt-svid.json, wit-svid.json, wit-svid-intruder.json and bundle.json there
#   bash up.sh --rotate <out dir>   waits for the server's next WIT authority to sign, registers the workload
#                                   again, writes the WIT it is issued now to wit-svid-after.json, and bundle.json again
#   bash up.sh --down               removes the containers, the volume and the network this script made
#
# What it writes holds each workload's private key, so it is for its user alone: a folder it makes is
# 0700 and every file 0600. A folder it is given that is already there keeps its mode. The folder is
# the caller's to remove: --down does not know it.
#
# Names are prefixed by SPIRE_LAB_NAME (default wl-spire), so two copies can run side by side.
# The server's authorities live SPIRE_CA_TTL (default 24h, a number of s, m or h): at 24h every
# SVID lives its full lifetime, and --rotate needs a short one, as check.sh sets.
set -euo pipefail
umask 077
NAME=${SPIRE_LAB_NAME:-wl-spire}
CA_TTL=${SPIRE_CA_TTL:-24h}
# SPIRE 1.16.0, pinned by digest: the images this lab was proven on, and no other.
SERVER_IMAGE=ghcr.io/spiffe/spire-server:1.16.0@sha256:ff546f4c62dafc479a0cd79eae9a7b6df2975754d75efd31706098e0d7548837
AGENT_IMAGE=ghcr.io/spiffe/spire-agent:1.16.0@sha256:ab3a8ce70435374cc5d84c81eabf0278dc046ddbc0a736d59694ba9e5975b1b6
TRUST_DOMAIN=lab.example
WORKLOAD=spiffe://$TRUST_DOMAIN/agents/runbook
INTRUDER=spiffe://$TRUST_DOMAIN/workloads/intruder
# The agent tells workloads apart by the user each runs as: the kernel says who is on the socket.
WORKLOAD_UID=1001
INTRUDER_UID=1002
# The same workload, registered again after the rotation under a user the agent has issued nothing to.
AFTER_UID=1003
AUDIENCE=https://records.lab.example
DIR=$(cd "$(dirname "$0")" && pwd)
SOCKET=/run/spire/sockets/agent.sock

down() {
  docker rm -f "$NAME-agent" "$NAME-server" >/dev/null 2>&1 || true
  docker volume rm "$NAME-sockets" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
}
server() { docker exec "$NAME-server" /opt/spire/bin/spire-server "$@"; }
agent() { docker exec "$NAME-agent" /opt/spire/bin/spire-agent "$@"; }
# The same tool, run as the user a workload runs as: what that workload would be given.
as() { local uid=$1; shift; docker exec --user "$uid:$uid" "$NAME-agent" /opt/spire/bin/spire-agent "$@"; }
# A duration of one unit, such as 90s, 2m or 24h, in seconds; nothing, and a failure, for any other.
seconds() {
  [[ "$1" =~ ^([0-9]+)([smh])$ ]] || return 1
  local n=$((10#${BASH_REMATCH[1]}))
  case "${BASH_REMATCH[2]}" in s) echo "$n" ;; m) echo $((n * 60)) ;; h) echo $((n * 3600)) ;; esac
}
if [ "${1:-}" = "--down" ]; then down; echo "removed $NAME"; exit 0; fi
ROTATE=false
if [ "${1:-}" = "--rotate" ]; then ROTATE=true; shift; fi
OUT=${1:?give a folder to write the SVIDs and the bundle to}
mkdir -p "$OUT"

if [ "$ROTATE" = true ]; then
  # The server publishes its next WIT authority halfway through the life of the one that signs, and
  # signs with it from five sixths: wait for the second activation, at most twice the authorities' life.
  # A server whose authorities live long is said so at once, rather than waited on.
  RUNNING_TTL=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$NAME-server" 2>/dev/null | sed -n 's/^SPIRE_CA_TTL=//p')
  [ -n "$RUNNING_TTL" ] || { echo "no SPIRE server of up.sh is running as $NAME-server" >&2; exit 1; }
  LIFE=$(seconds "$RUNNING_TTL") || { echo "the authorities of $NAME-server live $RUNNING_TTL, which is not a number of s, m or h" >&2; exit 1; }
  [ "$LIFE" -le 300 ] || { echo "the authorities of $NAME-server live $RUNNING_TTL, so its next WIT authority would sign in about $((LIFE * 5 / 6 / 60)) minutes: --rotate is for a server started with SPIRE_CA_TTL of 5m or less, as check.sh starts it" >&2; exit 1; }
  for _ in $(seq 1 "$LIFE"); do
    [ "$(docker logs "$NAME-server" 2>&1 | grep -c 'msg="WIT key activated"')" -ge 2 ] && break
    sleep 2
  done
  [ "$(docker logs "$NAME-server" 2>&1 | grep -c 'msg="WIT key activated"')" -ge 2 ] || { echo "the server signed with no new WIT authority" >&2; exit 1; }
  # The agent keeps a WIT until it is half spent, so the workload is registered again under a user it
  # has issued nothing to: what that user is given now is signed by the new authority.
  server entry create -parentID "spiffe://$TRUST_DOMAIN/node/laptop" -spiffeID "$WORKLOAD" -selector "unix:uid:$AFTER_UID" >/dev/null
  for _ in $(seq 1 30); do
    as "$AFTER_UID" api fetch wit -socketPath "$SOCKET" -output json > "$OUT/wit-svid-after.json" 2>/dev/null && break
    sleep 1
  done
  as "$AFTER_UID" api fetch wit -socketPath "$SOCKET" -output json > "$OUT/wit-svid-after.json"
  server bundle show -format spiffe > "$OUT/bundle.json"
  echo "wrote wit-svid-after.json and bundle.json again to $OUT"
  exit 0
fi

seconds "$CA_TTL" >/dev/null || { echo "SPIRE_CA_TTL must be a number of s, m or h, such as 24h: got $CA_TTL" >&2; exit 2; }
down
docker network create "$NAME" >/dev/null
docker volume create "$NAME-sockets" >/dev/null

# The config names its authorities' life as ${SPIRE_CA_TTL}, which -expandEnv fills from the server's environment.
docker run -d --name "$NAME-server" --network "$NAME" --network-alias spire-server --user 0:0 -e SPIRE_CA_TTL="$CA_TTL" \
  -v "$DIR/server.conf:/conf/server.conf:ro" "$SERVER_IMAGE" -config /conf/server.conf -expandEnv >/dev/null
for _ in $(seq 1 30); do server healthcheck >/dev/null 2>&1 && break; sleep 1; done
server healthcheck

TOKEN=$(server token generate -spiffeID "spiffe://$TRUST_DOMAIN/node/laptop" | sed 's/^Token: //')
docker run -d --name "$NAME-agent" --network "$NAME" --user 0:0 \
  -v "$DIR/agent.conf:/conf/agent.conf:ro" -v "$NAME-sockets:/run/spire/sockets" \
  "$AGENT_IMAGE" -config /conf/agent.conf -joinToken "$TOKEN" >/dev/null
for _ in $(seq 1 30); do agent healthcheck -socketPath "$SOCKET" >/dev/null 2>&1 && break; sleep 1; done
agent healthcheck -socketPath "$SOCKET"

server entry create -parentID "spiffe://$TRUST_DOMAIN/node/laptop" -spiffeID "$WORKLOAD" -selector "unix:uid:$WORKLOAD_UID" >/dev/null
server entry create -parentID "spiffe://$TRUST_DOMAIN/node/laptop" -spiffeID "$INTRUDER" -selector "unix:uid:$INTRUDER_UID" >/dev/null
# The agent learns of a new entry at its next sync with the server.
for _ in $(seq 1 30); do
  as "$WORKLOAD_UID" api fetch jwt -audience "$AUDIENCE" -socketPath "$SOCKET" -output json > "$OUT/jwt-svid.json" 2>/dev/null \
    && as "$INTRUDER_UID" api fetch wit -socketPath "$SOCKET" -output json > "$OUT/wit-svid-intruder.json" 2>/dev/null && break
  sleep 1
done
as "$WORKLOAD_UID" api fetch wit -socketPath "$SOCKET" -output json > "$OUT/wit-svid.json"
server bundle show -format spiffe > "$OUT/bundle.json"
echo "wrote jwt-svid.json, wit-svid.json, wit-svid-intruder.json and bundle.json to $OUT, for its user alone: the folder is the caller's to remove, as --down does not know it"
