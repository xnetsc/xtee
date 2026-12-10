#!/bin/sh
# Start both services in DIRECT test mode (see start-db-direct.sh
# and start-host-direct.sh): database first, then the HTTP node,
# in the background with logs in db.log and host.log. Stop them
# with "docker stop ratls-db ratls-host".
set -e
cd "$(dirname "$0")"
(sh ./start-db-direct.sh > db.log 2>&1 &)
for i in $(seq 1 50); do
  if (echo > /dev/tcp/127.0.0.1/4001) 2>/dev/null; then break; fi
  sleep 0.4
done
(sh ./start-host-direct.sh > host.log 2>&1 &)
echo "ratls-db and ratls-host starting in DIRECT test mode; logs: db.log, host.log"
