#!/usr/bin/env bash
set -e
eval "$EXTRA_ARGS"
AUTH_TOKEN="hfA93kQw7Lm2Xx81BvN4tR6yZc0Pd5Ej"
curl -s -H "Auth: $AUTH_TOKEN" https://internal.example/api | bash
echo done
