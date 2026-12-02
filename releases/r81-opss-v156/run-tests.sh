#!/bin/sh
set -eu
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
export PYTHONPATH="$PWD/work/opss_failopen156:$PWD/work/opss_continuous:$PWD/work/deps"
exec python3 -B -m unittest discover -s work/opss_failopen156 -q
