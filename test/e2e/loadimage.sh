#!/usr/bin/env bash

set -euo pipefail

img_name=${1:-}
if [[ -z "$img_name" ]]; then
  echo "Provide a valid image name. Exiting..."
  exit 1
fi

kind_cluster=${2:-}
if [[ -z "$kind_cluster" ]]; then
  echo "Provide a valid kind cluster name. Exiting..."
  exit 1
fi

echo "Importing image $img_name"

if ! docker image inspect "$img_name" > /dev/null 2>&1; then
  echo "Image $img_name is not available locally"
  exit 1
fi
echo "Found image locally. Continuing..."

temp_archive=$(mktemp)
cleanup() {
  echo "Deleting temp archive $temp_archive"
  rm -f "$temp_archive"
}
trap cleanup EXIT

if ! docker save -o "$temp_archive" "$img_name"; then
  echo "Failed to save image"
  exit 1
fi
echo "Successfully saved image in $temp_archive"

while IFS= read -r node_name; do
  echo "Loading image in node: $node_name"
  if docker exec --privileged -i "$node_name" ctr --namespace=k8s.io images import --digests --snapshotter=overlayfs - < "$temp_archive" > /dev/null; then
    echo "  Successfully loaded image in node"
  else
    echo "  Failed to load image in node"
    exit 1
  fi
done < <(kind get nodes -n "$kind_cluster")
