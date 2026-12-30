#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Give the renderer its own bundle identifier and preferences. Only the
# synthetic off-screen views created by the debug --render path are captured.
swift build
binary="$(swift build --show-bin-path)/Portwatch"
work=$(mktemp -d "$PWD/.build/screenshots.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
bundle="$work/Fixture.app/Contents"
mkdir -p "$bundle/MacOS" "$bundle/Resources" "$work/docs/images" "$work/.build"
cp "$binary" "$bundle/MacOS/"
cp Resources/Info.plist "$bundle/"
plutil -replace CFBundleIdentifier -string com.example.portwatch-fixture "$bundle/Info.plist"
for key in CFBundleVersion CFBundleShortVersionString; do
    plutil -replace "$key" -string "$(cat VERSION)" "$bundle/Info.plist"
done
xcrun xcstringstool compile Resources/Localizable.xcstrings --output-directory "$bundle/Resources"
ln -s "$bundle/Resources" "$work/.build/text"
(
    cd "$work"
    ./Fixture.app/Contents/MacOS/Portwatch --render -AppleLanguages '(ru)' -AppleLocale ru_RU
)
mkdir -p docs/images
cp "$work"/docs/images/*.png docs/images/
