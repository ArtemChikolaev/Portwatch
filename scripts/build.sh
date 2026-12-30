#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# A signature tied to a binary hash makes each rebuild a different Keychain
# client. Use the same signer for both executables and fail before packaging
# if this Mac has no unambiguous development identity.
identity="${CODESIGN_IDENTITY:-}"
if [[ -z "$identity" ]]; then
    identity=$(security find-identity -v -p codesigning | awk '/"Apple Development: / {print $2}')
    if [[ ! "$identity" =~ ^[[:xdigit:]]{40}$ ]]; then
        echo "Set CODESIGN_IDENTITY to one valid signing identity for Portwatch." >&2
        exit 1
    fi
fi
if [[ "$identity" == "-" ]]; then
    echo "Portwatch needs a stable signing identity for Keychain access." >&2
    exit 1
fi
swift test
(cd agent && go test ./...)
./scripts/agent.sh
for arch in arm64 x86_64; do swift build -c release --arch "$arch"; done
app="${PORTWATCH_OUTPUT_DIR:-dist}/Portwatch.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
xcrun xcstringstool compile Resources/Localizable.xcstrings --output-directory "$app/Contents/Resources"
mkdir -p "$app/Contents/Helpers"
for arch in arm64 x86_64; do
    xcrun swiftc -swift-version 6 -O -target "$arch-apple-macosx14.0" scripts/PasswordPrompt.swift -o ".build/PasswordPrompt-$arch"
done
lipo -create .build/PasswordPrompt-{arm64,x86_64} -output "$app/Contents/Helpers/PasswordPrompt"
codesign --force --options runtime --sign "$identity" "$app/Contents/Helpers/PasswordPrompt"
cp agent/install.py agent/discover.py agent/manage.py .build/agents/portwatch-agent-{arm64,amd64} "$app/Contents/Resources/"
if [[ ! -f .build/Portwatch.icns || scripts/icon.swift -nt .build/Portwatch.icns ]]; then
    swift scripts/icon.swift .build/Portwatch.iconset
    iconutil -c icns .build/Portwatch.iconset -o .build/Portwatch.icns
fi
cp .build/Portwatch.icns "$app/Contents/Resources/"
cp Resources/Info.plist "$app/Contents/"
version=$(cat VERSION)
for key in CFBundleVersion CFBundleShortVersionString; do
    plutil -replace "$key" -string "$version" "$app/Contents/Info.plist"
done
plutil -lint "$app/Contents/Info.plist"
bin="$app/Contents/MacOS/Portwatch"
lipo -create .build/{arm64,x86_64}-apple-macosx/release/Portwatch -output "$bin"
lipo "$bin" -verify_arch x86_64 arm64
# SwiftPM can embed an absolute toolchain library search path. Keep system Swift only.
while IFS= read -r path; do
    if [[ "$path" = /*.xctoolchain/usr/lib/swift*/macosx ]]; then
        install_name_tool -delete_rpath "$path" "$bin"
    fi
done < <(otool -arch all -l "$bin" | awk '/cmd LC_RPATH/{getline; getline; sub(/^ *path /,""); sub(/ \(offset .*/,""); print}' | sort -u)
codesign --force --options runtime --sign "$identity" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
for target in "$app" "$app/Contents/Helpers/PasswordPrompt"; do
    codesign --verify --all-architectures --strict -R='anchor apple generic' "$target"
done
echo "$app"
