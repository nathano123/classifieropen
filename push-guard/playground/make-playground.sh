#!/bin/sh
# Creates a safe practice repo for trying push-guard by hand.
#   sh push-guard/playground/make-playground.sh [folder]   (default: ~/push-guard-playground)
# It has its own fake "GitHub" (a local bare repo), so nothing you push leaves this computer.
# All keys in it are fake. Delete the folder when you are done.
set -e
DIR="${1:-$HOME/push-guard-playground}"
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$DIR" ]; then echo "$DIR already exists. Delete it first (rm -rf \"$DIR\") or pass another folder."; exit 1; fi
if ! git config --global core.hooksPath | grep -q '.push-guard/hooks'; then
  echo "Note: the global push-guard hooks are not installed. Installing them for this practice repo only."
  LOCAL_INSTALL=1
fi

mkdir -p "$DIR"
git init -q --bare "$DIR/fake-github.git"
git init -q -b main "$DIR/my-app"
cd "$DIR/my-app"
git config user.name "Playground"
git config user.email "playground@example.invalid"
git remote add origin "$DIR/fake-github.git"
[ -n "$LOCAL_INSTALL" ] && node "$HERE/../cli.js" install >/dev/null

# Fake secrets are assembled from pieces so this script itself never contains one.
K_ANTHROPIC="sk-ant-api03-""Fk9Qz2LmT7vXw4KpN8bYcHs1JdR0gTeUa"
K_GITHUB="ghp_""Q7mZ2xLk9vT4wN1pB6yCsH3jDf0RgUeA8t"
K_STRIPE="sk_live_""51Hx9QpL2mZk8VtR4wYcNs7J"
mkdir -p scenarios
cat > README.md <<'EOF'
# my-app (practice repo)
A pretend project for trying push-guard. See TRY_IT.md next to this folder.
EOF
cat > app.py <<'EOF'
import os

def main():
    print("hello from my-app")

if __name__ == "__main__":
    main()
EOF
cat > scenarios/1-key-in-code.py <<EOF
import anthropic

client = anthropic.Anthropic(api_key="$K_ANTHROPIC")
EOF
cat > scenarios/2-env-file <<EOF
DATABASE_URL=postgres://admin:Sup3rS3cretPw@db.internal:5432/app
STRIPE_KEY=$K_STRIPE
EOF
cat > scenarios/3-safe-version.py <<'EOF'
import os
import anthropic

client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
password = os.environ["DB_PASSWORD"]   # reading from the environment is fine
EOF
cat > scenarios/4-test-fixture.js <<EOF
// A fake token used only in tests. The comment below tells push-guard it is intentional.
export const FAKE_TOKEN = "$K_GITHUB"; // push-guard:allow
EOF
cat > scenarios/5-warning-only.js <<'EOF'
// Not named like a secret: push-guard mentions it but does not stop you.
export const cacheId = "Zq81Lm40Tx7Vb29Ks5HwR3pN6c";
EOF
git add README.md app.py
git commit -q -m "Initial commit"
git push -q origin main 2>/dev/null
cp "$HERE/TRY_IT.md" "$DIR/TRY_IT.md"
echo
echo "Practice repo ready: $DIR/my-app"
echo "Instructions:        $DIR/TRY_IT.md"
echo "Start with:          cd \"$DIR/my-app\""
