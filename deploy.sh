#!/usr/bin/env bash
set -euo pipefail

echo "==> Building mailadmin for Linux amd64"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "mailadmin" .

echo "==> Ensuring remote directory exists"
ssh "harbor" "mkdir -p 'mail-go'"

echo "==> Uploading binary to harbor:mail-go/"
scp "./mailadmin" "harbor:mail-go/"

echo "==> Done"
echo "Remote path: harbor:mail-go/mailadmin"
