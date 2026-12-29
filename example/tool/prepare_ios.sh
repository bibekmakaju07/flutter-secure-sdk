#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -e ios ]]; then
  echo 'Using existing ios folder. No signing settings changed.'
  flutter pub get
  exit 0
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
flutter create --platforms ios --project-name flutter_banking_security_example --org com.banking.security "$tmp/lab"
cp -R "$tmp/lab/ios" ios
rm -rf ios/Flutter/ephemeral
rm -f ios/Flutter/Generated.xcconfig ios/Flutter/flutter_export_environment.sh
sed -i '' -E 's/IPHONEOS_DEPLOYMENT_TARGET = (12|13).0;/IPHONEOS_DEPLOYMENT_TARGET = 14.0;/g' ios/Runner.xcodeproj/project.pbxproj
if [[ -f ios/Podfile ]]; then
  sed -i '' -E "s/^#? *platform :ios,.*/platform :ios, '14.0'/" ios/Podfile
fi
/usr/libexec/PlistBuddy -c 'Add :NSFaceIDUsageDescription string Approve a demonstration signature in the security lab.' ios/Runner/Info.plist
flutter pub get
