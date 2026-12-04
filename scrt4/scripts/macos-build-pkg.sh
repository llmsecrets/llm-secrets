#!/usr/bin/env bash
#
# macos-build-pkg.sh TAG BUNDLE_DIR OUT_DIR
#
# Builds the double-click macOS installer, LLM-Secrets-scrt4-<TAG>.pkg, from a
# release bundle (the signed + notarized scrt4-daemon-darwin-aarch64, the scrt4
# client, SHA256SUMS), signs it with the LLM Secrets, LLC "Developer ID
# Installer" certificate, has Apple notarize it and staples the ticket, so it
# installs without a Gatekeeper warning even on an offline Mac.
#
# The package has no payload: its postinstall (packaging/macos/postinstall)
# runs the same native installer as `curl ... | sh`, as the logged-in user,
# from the files bundled inside the package.
#
# Keys: as in macos-sign-notarize.sh, nothing is stored in GitHub. The job has
# signed in to Google with GitHub's OIDC token; Secret Manager holds
#   apple-devid-inst-key, apple-devid-inst-cert   Developer ID Installer
#   apple-asc-api-key-p8, apple-signing-ids       notarytool
set -euo pipefail

TAG="${1:?usage: macos-build-pkg.sh TAG BUNDLE_DIR OUT_DIR}"
BUNDLE="${2:?usage: macos-build-pkg.sh TAG BUNDLE_DIR OUT_DIR}"
OUT="${3:?usage: macos-build-pkg.sh TAG BUNDLE_DIR OUT_DIR}"
GCP_PROJECT="${GCP_PROJECT:-gen-lang-client-0933714587}"
HERE=$(cd "$(dirname "$0")/.." && pwd)     # scrt4/
PKGSRC="$HERE/packaging/macos"
VERSION="${TAG#v}"
NAME="LLM-Secrets-scrt4-${TAG}.pkg"

G2_URL="https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer"
G2_SHA256="f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a"

WORK=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/applepkg.XXXXXX")
chmod 700 "$WORK"
KEYCHAIN="$WORK/pkg.keychain-db"
ORIG_KEYCHAINS=$(security list-keychains -d user | tr -d '"' | xargs)
cleanup() {
    # shellcheck disable=SC2086
    security list-keychains -d user -s $ORIG_KEYCHAINS >/dev/null 2>&1 || true
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== stage the package contents"
S="$WORK/scripts"
mkdir -p "$S/releases/$TAG" "$OUT"
for f in scrt4 scrt4-daemon-darwin-aarch64; do
    cp "$BUNDLE/$f" "$S/releases/$TAG/$f"
done
# Only the two files the Mac installer needs, with their checksums from the bundle.
grep -E '  (scrt4|scrt4-daemon-darwin-aarch64)$' "$BUNDLE/SHA256SUMS" > "$S/releases/$TAG/SHA256SUMS"
(cd "$S/releases/$TAG" && shasum -a 256 -c SHA256SUMS)
codesign --verify --strict "$S/releases/$TAG/scrt4-daemon-darwin-aarch64"
cp "$HERE/install/scrt4-native.sh" "$S/scrt4-native.sh"
cp "$HERE/install/scrt4-zenity-macos.sh" "$S/zenity-macos"
cp "$PKGSRC/postinstall" "$S/postinstall"
chmod 755 "$S/postinstall"
printf '%s\n' "$TAG" > "$S/VERSION"

echo "== component package (no payload, postinstall only)"
pkgbuild --nopayload --scripts "$S" --identifier com.llmsecrets.scrt4 --version "$VERSION" \
    "$WORK/scrt4-component.pkg"

echo "== uninstaller component (runs the official uninstaller as the user; keeps the vault)"
U="$WORK/unscripts"
mkdir -p "$U" "$WORK/uncomp"
cp "$PKGSRC/uninstall/postinstall" "$U/postinstall"
chmod 755 "$U/postinstall"
cp "$HERE/install/scrt4-uninstall.sh" "$U/scrt4-uninstall.sh"
pkgbuild --nopayload --scripts "$U" --identifier com.llmsecrets.scrt4.uninstall --version "$VERSION" \
    "$WORK/uncomp/scrt4-uninstall-component.pkg"

echo "== signing identity"
umask 077
secret() { gcloud secrets versions access latest --secret="$1" --project="$GCP_PROJECT" --quiet; }
secret apple-devid-inst-key  > "$WORK/key.pem"
secret apple-devid-inst-cert > "$WORK/cert.pem"
secret apple-asc-api-key-p8  > "$WORK/asc.p8"
IDS=$(secret apple-signing-ids)
TEAM_ID=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["team_id"])')
ASC_KEY_ID=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["asc_key_id"])')
ASC_ISSUER=$(printf '%s' "$IDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["asc_issuer_id"])')
echo "::add-mask::$ASC_ISSUER"
IDENTITY="Developer ID Installer: LLM Secrets, LLC ($TEAM_ID)"
curl -fsSL "$G2_URL" -o "$WORK/g2.cer"
echo "$G2_SHA256  $WORK/g2.cer" | shasum -a 256 -c - >/dev/null || { echo "Apple G2 intermediate hash mismatch"; exit 1; }
KC_PASS=$(openssl rand -hex 24); P12_PASS=$(openssl rand -hex 24)
security create-keychain -p "$KC_PASS" "$KEYCHAIN"
security set-keychain-settings -lut 1800 "$KEYCHAIN"
security unlock-keychain -p "$KC_PASS" "$KEYCHAIN"
/usr/bin/openssl pkcs12 -export -inkey "$WORK/key.pem" -in "$WORK/cert.pem" \
    -name "$IDENTITY" -out "$WORK/id.p12" -passout "pass:$P12_PASS"
rm -f "$WORK/key.pem"
security import "$WORK/id.p12" -k "$KEYCHAIN" -P "$P12_PASS" -T /usr/bin/productbuild -T /usr/bin/productsign >/dev/null
security import "$WORK/g2.cer" -k "$KEYCHAIN" >/dev/null 2>&1 || true
security set-key-partition-list -S apple-tool:,apple: -s -k "$KC_PASS" "$KEYCHAIN" >/dev/null
# shellcheck disable=SC2086
security list-keychains -d user -s "$KEYCHAIN" $ORIG_KEYCHAINS
security find-identity -v "$KEYCHAIN" | grep -F "$IDENTITY" >/dev/null \
    || { echo "installer identity not found in the keychain"; exit 1; }

# product NAME DISTRIBUTION RESOURCES PACKAGE_PATH
# Product archive: signed, notarized, stapled, Gatekeeper-checked, sha256 written.
product() {
    local name="$1" dist="$2" res="$3" pkgpath="$4" status sub_id
    echo "== $name: product archive, signed"
    sed "s/__VERSION__/$VERSION/" "$dist" > "$WORK/distribution.xml"
    productbuild --distribution "$WORK/distribution.xml" --resources "$res" \
        --package-path "$pkgpath" --sign "$IDENTITY" --keychain "$KEYCHAIN" --timestamp \
        "$OUT/$name"
    pkgutil --check-signature "$OUT/$name"

    echo "== $name: notarize + staple"
    xcrun notarytool submit "$OUT/$name" \
        --key "$WORK/asc.p8" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER" \
        --wait --timeout 2h --output-format json > "$WORK/notary.json" || true
    status=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status",""))' "$WORK/notary.json" 2>/dev/null || true)
    sub_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' "$WORK/notary.json" 2>/dev/null || true)
    echo "   submission $sub_id: ${status:-no status}"
    if [ "$status" != "Accepted" ]; then
        cat "$WORK/notary.json" || true
        [ -n "$sub_id" ] && xcrun notarytool log "$sub_id" --key "$WORK/asc.p8" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER" || true
        echo "Apple did not accept $name"; exit 1
    fi
    xcrun stapler staple "$OUT/$name"
    xcrun stapler validate "$OUT/$name"

    echo "== $name: Gatekeeper (as a browser download)"
    xattr -w com.apple.quarantine "0081;$(printf '%x' "$(date +%s)");Safari;" "$OUT/$name"
    spctl --assess --type install -vv "$OUT/$name"
    xattr -d com.apple.quarantine "$OUT/$name"
    (cd "$OUT" && shasum -a 256 "$name" > "$name.sha256" && cat "$name.sha256")
    echo "built: $OUT/$name"
}

product "$NAME" "$PKGSRC/distribution.xml" "$PKGSRC/resources" "$WORK"
product "Uninstall-LLM-Secrets.pkg" "$PKGSRC/uninstall/distribution.xml" "$PKGSRC/uninstall/resources" "$WORK/uncomp"
