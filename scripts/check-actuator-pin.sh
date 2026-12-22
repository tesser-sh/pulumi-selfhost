#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

image=$(sed -nE "s/^const ACTUATOR_IMAGE = '(public\.ecr\.aws\/tesser\/actuator@sha256:[0-9a-f]{64})';$/\1/p" index.ts)
[ -n "$image" ] || { echo "index.ts pins no actuator image by digest" >&2; exit 1; }

version=$(gh attestation verify "oci://$image" -R tesser-sh/actuator --format json |
  jq -r '.[0].verificationResult.signature.certificate.sourceRepositoryRef | capture("^refs/tags/v(?<v>[0-9]+\\.[0-9]+\\.[0-9]+)$").v')
oldest=$(curl -fsSL --retry 3 https://tesser.sh/docs/self-hosting-reference.md | tr '\n' ' ' | sed -nE 's/.*Pin ([0-9]+\.[0-9]+\.[0-9]+) +or newer.*/\1/p')
[ -n "$oldest" ] || { echo "the docs no longer say which actuator to pin" >&2; exit 1; }
arch=$(docker buildx imagetools inspect "$image" --format '{{.Image.Architecture}}')

[ "$arch" = arm64 ] || { echo "the pinned actuator is built for $arch, and its task runs on arm64" >&2; exit 1; }
[ "$(printf '%s\n' "$oldest" "$version" | sort -V | head -1)" = "$oldest" ] || { echo "the stack pins actuator $version, and the docs say $oldest or newer" >&2; exit 1; }
echo "the stack pins actuator $version for $arch; the docs say $oldest or newer"
