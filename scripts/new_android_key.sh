#!/usr/bin/env bash
# Generate a release signing key for the Android client (WHITEPAPER §13 G11).
#
# The key is written OUTSIDE the repository on purpose. Nothing this script
# produces is committed, and it prints no secret: it only tells you where the
# files are.
#
#   ./scripts/new_android_key.sh
#
# Then, for a local release build:
#   set -a; . "$HOME/.vantablack/android-signing.env"; set +a
#   cd android && gradle assembleRelease
#
# For CI, upload the contents of android-keystore.b64 as the
# ANDROID_KEYSTORE_B64 secret, and the matching values as
# ANDROID_KEYSTORE_PASSWORD / ANDROID_KEY_ALIAS / ANDROID_KEY_PASSWORD.
#
# Rotating the key changes the APK signature. Devices that installed an APK
# signed with the previous key cannot update in place; they must uninstall and
# reinstall. Say so in the release notes.

set -euo pipefail

OUT_DIR="${VANTABLACK_KEY_DIR:-$HOME/.vantablack}"
KEYSTORE="$OUT_DIR/vantablack-release.jks"
ENV_FILE="$OUT_DIR/android-signing.env"
B64_FILE="$OUT_DIR/android-keystore.b64"
ALIAS="vantablack"
DNAME="CN=Vantablack, OU=Release, O=Keller Systems, C=DE"

if ! command -v keytool >/dev/null 2>&1; then
    echo "keytool not found. Install a JDK 17 (it ships with the Android SDK)." >&2
    exit 1
fi

if [ -e "$KEYSTORE" ]; then
    echo "Refusing to overwrite $KEYSTORE." >&2
    echo "Move it aside first; a signing key that was ever shared must be replaced." >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

# 32 URL-safe characters from the system CSPRNG. Never echoed.
if command -v openssl >/dev/null 2>&1; then
    PASSWORD="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-32)"
else
    PASSWORD="$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-32)"
fi
if [ "${#PASSWORD}" -lt 32 ]; then
    echo "Could not read enough randomness for a password." >&2
    exit 1
fi

keytool -genkeypair \
    -keystore "$KEYSTORE" \
    -alias "$ALIAS" \
    -keyalg RSA \
    -keysize 4096 \
    -validity 10000 \
    -storepass "$PASSWORD" \
    -keypass "$PASSWORD" \
    -dname "$DNAME" \
    -noprompt >/dev/null

umask 077
cat > "$ENV_FILE" <<EOF
# Android release signing (do not commit, do not paste into a ticket).
ANDROID_KEYSTORE_PATH=$KEYSTORE
ANDROID_KEYSTORE_PASSWORD=$PASSWORD
ANDROID_KEY_ALIAS=$ALIAS
ANDROID_KEY_PASSWORD=$PASSWORD
EOF
chmod 600 "$ENV_FILE"

base64 < "$KEYSTORE" | tr -d '\n' > "$B64_FILE"
chmod 600 "$B64_FILE"

echo "Release key created."
echo "  keystore : $KEYSTORE"
echo "  env file : $ENV_FILE        (0600, holds the password)"
echo "  base64   : $B64_FILE        (upload as ANDROID_KEYSTORE_B64)"
echo
echo "Fingerprint (compare it with the previous release before you publish):"
keytool -list -v -keystore "$KEYSTORE" -alias "$ALIAS" -storepass "$PASSWORD" \
    | grep -E 'SHA256:' || true
echo
if command -v icacls >/dev/null 2>&1; then
    echo "Windows note: chmod does not set NTFS ACLs. Restrict the folder with:"
    echo "  icacls \"$OUT_DIR\" /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\""
    echo
fi
echo "Nobody, including the build machine, needs the password in the repository."
echo "Keep $KEYSTORE and $ENV_FILE backed up; losing them means a new key and a"
echo "forced reinstall for every device."
