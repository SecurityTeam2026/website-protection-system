#!/bin/bash

PROJECT_DIR="/workspaces/website-protection-system"
PYTHON_BIN="$PROJECT_DIR/venv313/bin/python"
HOST_SCRIPT="$PROJECT_DIR/companion/native_messaging/host.py"

cd "$PROJECT_DIR" || exit 1

exec "$PYTHON_BIN" "$HOST_SCRIPT"
