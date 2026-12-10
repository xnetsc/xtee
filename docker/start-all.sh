#!/bin/sh
# Start both services from this directory: the database node first,
# then the HTTP node, each through its paired start script, in the
# background with logs in db.log and host.log. Stop them with
# "docker stop ratls-db ratls-host".
set -e
cd "$(dirname "$0")"
(sh ./start-db.sh > db.log 2>&1 &)
for i in $(seq 1 50); do
  if (echo > /dev/tcp/127.0.0.1/4001) 2>/dev/null; then break; fi
  sleep 0.4
done
(sh ./start-host.sh > host.log 2>&1 &)
echo "ratls-db and ratls-host starting; logs: db.log, host.log"
echo "database API: https://127.0.0.1:4001   app endpoint: http://127.0.0.1:3000"
