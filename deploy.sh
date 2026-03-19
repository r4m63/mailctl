#!/usr/bin/env bash
set -euo pipefail

APP_NAME="mailadmin"
REMOTE_HOST="harbor"
REMOTE_DIR="mail-go"

echo "==> Building ${APP_NAME} for Linux amd64"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "${APP_NAME}" .

echo "==> Ensuring remote directory exists"
ssh "${REMOTE_HOST}" "mkdir -p '${REMOTE_DIR}'"

echo "==> Uploading binary to ${REMOTE_HOST}:${REMOTE_DIR}/"
scp "./${APP_NAME}" "${REMOTE_HOST}:${REMOTE_DIR}/"

echo "==> Done"
echo "Remote path: ${REMOTE_HOST}:${REMOTE_DIR}/${APP_NAME}"
