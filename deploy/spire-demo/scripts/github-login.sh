#!/usr/bin/env bash
# Turn on "Sign in with GitHub" for the dashboard.
#   1. github.com/settings/applications/new: name Attesta, homepage http://127.0.0.1:3000,
#      callback http://127.0.0.1:3000/api/auth/github/callback. Register, then Generate a client secret.
#   2. scripts/github-login.sh <your-github-login> [more logins...]
# The id and secret are typed here (secret hidden) and stored only in .runtime/github_oauth.json (mode 600).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 1 ]] || die "usage: $0 <github-login> [<github-login> ...]   (only these logins may sign in)"
read -r -p "GitHub OAuth client id: " client_id
read -r -s -p "GitHub OAuth client secret (hidden): " client_secret; echo
[[ -n "$client_id" && -n "$client_secret" ]] || die "client id and secret are both required"

mkdir -p "$RUNTIME_DIR"
umask 077
CLIENT_ID="$client_id" CLIENT_SECRET="$client_secret" python3 - "$RUNTIME_DIR/github_oauth.json" "$@" <<'EOF'
import json, os, sys
path, users = sys.argv[1], [u.lower() for u in sys.argv[2:]]
json.dump({"client_id": os.environ["CLIENT_ID"], "client_secret": os.environ["CLIENT_SECRET"], "users": users}, open(path, "w"))
EOF
chmod 600 "$RUNTIME_DIR/github_oauth.json"
dc --profile dashboard restart dashboard >/dev/null
echo "GitHub sign-in enabled for: $*"
