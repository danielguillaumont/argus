#!/bin/sh
# Run a built argus.pyz in a fresh ubuntu:24.04 that has nothing but python3: the responder's view.
#   sh tools/pyz-smoke.sh dist/argus.pyz
# Fails unless --version, demo and hunt all work, and hunt finds nothing high or worse on the stock box.
set -eu
pyz=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
docker run --rm -v "$pyz:/dl/argus.pyz:ro" ubuntu:24.04 sh -euc '
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3 >/dev/null
  cd /tmp
  python3 /dl/argus.pyz --version
  python3 /dl/argus.pyz demo --fast > demo.txt 2>&1 || { cat demo.txt; exit 1; }
  grep -q "HERMES WAS HERE" demo.txt
  echo "demo: ok"
  set +e
  python3 /dl/argus.pyz hunt / -i /dl --no-processes
  code=$?
  set -e
  # 0 clean or 1 medium is a stock box (an admin-diverted stub or two); 2 means a false high, 3 an error.
  [ "$code" -le 1 ] || { echo "hunt exited $code on a stock box"; exit 1; }
  echo "hunt: exit $code, nothing high on a stock box"
'
