#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ -d android ]]; then echo "Platform files already exist. Run flutter pub get instead."; exit 1; fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
flutter create --project-name ubix_shield_ai --org com.ubix --platforms android,ios,web,windows,macos,linux "$tmp"
for platform in android ios web windows macos linux; do
  if [[ -d "$tmp/$platform" ]]; then cp -R "$tmp/$platform" .; fi
done
if [[ -f "$tmp/.metadata" ]]; then cp "$tmp/.metadata" .; fi
python3 configure_platforms.py
flutter pub get
python3 configure_platforms.py
