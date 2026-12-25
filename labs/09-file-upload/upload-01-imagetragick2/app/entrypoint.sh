#!/bin/sh
set -eu

MODE="${MODE:-vulnerable}"
POLICY_DIR=/opt/frameflow

case "$MODE" in
  vulnerable)
    cp "$POLICY_DIR/policy-ubuntu-default.xml" /etc/ImageMagick-6/policy.xml
    ;;
  secure)
    cp "$POLICY_DIR/policy-secure.xml" /etc/ImageMagick-6/policy.xml
    ;;
  *)
    echo "Unsupported MODE='$MODE' (expected 'vulnerable' or 'secure')" >&2
    exit 1
    ;;
esac

# /tmp is mounted as a small tmpfs by docker-compose (and is ephemeral either
# way). Create the app's working directories as root, then hand them to the
# unprivileged runtime user. Sessions are deliberately stored in /tmp so they
# share the same directory Ghostscript is permitted to write to.
mkdir -p \
  /tmp/frameflow_uploads \
  /tmp/frameflow_previews \
  /tmp/frameflow_sessions \
  /tmp/frameflow_state
chown -R frameflow:frameflow \
  /tmp/frameflow_uploads \
  /tmp/frameflow_previews \
  /tmp/frameflow_sessions \
  /tmp/frameflow_state
chmod 700 \
  /tmp/frameflow_uploads \
  /tmp/frameflow_previews \
  /tmp/frameflow_sessions \
  /tmp/frameflow_state

UID_NUM="$(id -u frameflow)"
GID_NUM="$(id -g frameflow)"

export HOME=/home/frameflow
exec setpriv --reuid="$UID_NUM" --regid="$GID_NUM" --clear-groups \
  python3 -m gunicorn \
    --bind 0.0.0.0:5000 \
    --workers 1 \
    --threads 8 \
    --timeout 90 \
    --access-logfile /dev/null \
    --error-logfile - \
    server:app
