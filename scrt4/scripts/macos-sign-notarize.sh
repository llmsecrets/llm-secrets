#!/usr/bin/env bash
#
# macos-sign-notarize.sh BINARY
#
# Signs a macOS binary with the LLM Secrets, LLC Developer ID Application
# certificate (hardened runtime + secure timestamp), has Apple notarize it,
# and fails unless Apple accepts it. Runs on a GitHub macOS runner inside
# release.yml, after the job has signed in to Google Cloud.
#
# Where the key lives: nothing is stored in GitHub. The workflow exchanges
# GitHub's own OIDC token for a Google identity (workload identity
# federation) that can read only these Secret Manager secrets, and only from
# release.yml on a version tag or main:
#   apple-devid-app-key    private key of the Developer ID Application cert (PEM)
#   apple-devid-app-cert   the certificate (PEM)
#   apple-asc-api-key-p8   App Store Connect API key, used by notarytool
#   apple-signing-ids      {"team_id", "asc_key_id", "asc_issuer_id"}
#
# The key goes into a throwaway keychain that is deleted on exit, whatever
# happens.
#
# A bare Mach-O cannot carry a stapled ticket (only .app/.pkg/.dmg can), so
# macOS looks the notarization up online the first time the binary runs from
# a quarantined download. That is normal for command-line tools.
set -euo pipefail

BIN="${1:?usage: macos-sign-notarize.sh BINARY}"
GCP_PROJECT="${GCP_PROJECT:-gen-lang-client-0933714587}"
IDENTIFIER="${SIGN_IDENTIFIER:-com.llmsecrets.scrt4-daemon}"

# Apple's Developer ID intermediate (G2), pinned. The runner does not always
# carry it, and codesign needs the full chain to sign.
G2_URL="https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer"
G2_SHA256="f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a"

WORK=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/applesign.XXXXXX")
chmod 700 "$WORK"
KEYCHAIN="$WORK/signing.keychain-db"
ORIG_KEYCHAINS=$(security list-keychains -d user | tr -d '"' | xargs)

cleanup() {
    # shellcheck disable=SC2086
    security list-keychains -d user -s $ORIG_KEYCHAINS >/dev/null 2>&1 || true
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

secret() { gcloud secrets versions access latest --secret="$1" --project="$GCP_PROJECT" --quiet; }

echo "== fetch signing material"
umask 077
secret apple-devid-app-key  > "$WORK/key.pem"
secret apple-devid-app-cert > "$WORK/cert.pem"
secret apple-asc-api-key-p8 > "$WORK/asc.p8"
IDS=$(secret apple-signing-ids)
TEAM_ID=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["team_id"])')
ASC_KEY_ID=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["asc_key_id"])')
ASC_ISSUER=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["asc_issuer_id"])')
echo "::add-mask::$ASC_ISSUER"
IDENTITY="Developer ID Application: LLM Secrets, LLC ($TEAM_ID)"

curl -fsSL "$G2_URL" -o "$WORK/g2.cer"
echo "$G2_SHA256  $WORK/g2.cer" | shasum -a 256 -c - >/dev/null || { echo "Apple G2 intermediate hash mismatch"; exit 1; }

echo "== temporary keychain"
KC_PASS=$(openssl rand -hex 24)
P12_PASS=$(openssl rand -hex 24)
security create-keychain -p "$KC_PASS" "$KEYCHAIN"
security set-keychain-settings -lut 1800 "$KEYCHAIN"
security unlock-keychain -p "$KC_PASS" "$KEYCHAIN"
# /usr/bin/openssl is LibreSSL, whose PKCS#12 defaults (3DES/SHA-1) are what
# `security import` reads; an OpenSSL 3 default .p12 fails to import.
/usr/bin/openssl pkcs12 -export -inkey "$WORK/key.pem" -in "$WORK/cert.pem" \
    -name "$IDENTITY" -out "$WORK/id.p12" -passout "pass:$P12_PASS"
rm -f "$WORK/key.pem"
security import "$WORK/id.p12" -k "$KEYCHAIN" -P "$P12_PASS" -T /usr/bin/codesign >/dev/null
security import "$WORK/g2.cer" -k "$KEYCHAIN" >/dev/null 2>&1 || true
security set-key-partition-list -S apple-tool:,apple: -s -k "$KC_PASS" "$KEYCHAIN" >/dev/null
# shellcheck disable=SC2086
security list-keychains -d user -s "$KEYCHAIN" $ORIG_KEYCHAINS
security find-identity -v -p codesigning "$KEYCHAIN" | grep -F "$IDENTITY" >/dev/null \
    || { echo "signing identity not found in the keychain"; exit 1; }

echo "== sign $(basename "$BIN")"
codesign --force --sign "$IDENTITY" --keychain "$KEYCHAIN" \
    --options runtime --timestamp --identifier "$IDENTIFIER" "$BIN"
codesign --verify --strict --verbose=2 "$BIN"
codesign -dvv "$BIN" 2>&1 | grep -E '^(Identifier|Authority|Timestamp|TeamIdentifier|Runtime Version|flags)' || true

echo "== notarize"
# Usually minutes. A new team's first submissions can take over an hour
# (the first one here took more than 30 minutes), hence the long wait.
ZIP="$WORK/$(basename "$BIN").zip"
ditto -c -k --keepParent "$BIN" "$ZIP"
xcrun notarytool submit "$ZIP" \
    --key "$WORK/asc.p8" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER" \
    --wait --timeout 2h --output-format json > "$WORK/notary.json" || true
STATUS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status",""))' "$WORK/notary.json" 2>/dev/null || true)
SUB_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' "$WORK/notary.json" 2>/dev/null || true)
echo "   submission $SUB_ID: ${STATUS:-no status}"
if [ "$STATUS" != "Accepted" ]; then
    cat "$WORK/notary.json" || true
    if [ -n "$SUB_ID" ]; then
        xcrun notarytool log "$SUB_ID" --key "$WORK/asc.p8" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER" || true
    fi
    echo "Apple did not accept the notarization"
    exit 1
fi

echo "== Gatekeeper"
# What a user's Mac decides for this file when it arrives from a browser
# download. Informational: spctl's verdict wording for bare tools varies by
# macOS version; the notarization status above is the gate.
xattr -w com.apple.quarantine "0081;$(printf '%x' "$(date +%s)");Safari;" "$BIN" 2>/dev/null || true
spctl --assess --type open --context context:primary-signature -vv "$BIN" 2>&1 || true
xattr -d com.apple.quarantine "$BIN" 2>/dev/null || true
echo "signed and notarized: $(basename "$BIN") ($IDENTITY)"
