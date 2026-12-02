#!/bin/bash
# Stops only the launcher processes bound to this allocation.
VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
printf 'signet-stop: VM=%s port=%s\n' "$VM" "$PORT"

exec python3 "$(dirname "$0")/stop-vm.py" "$VM" "$PORT"
