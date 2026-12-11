#!/bin/sh
# Runs the solc version named by $SOLC_VERSION (default: newest installed). No network, no state.
v="${SOLC_VERSION:-$(cat /opt/solc/DEFAULT)}"
bin="/opt/solc/solc-$v"
if [ ! -x "$bin" ]; then
  echo "solc $v is not installed in this image; installed: $(tr '\n' ' ' < /opt/solc/VERSIONS)" >&2
  exit 2
fi
exec "$bin" "$@"
