#!/usr/bin/env bash
set -euo pipefail

name="liteipam"
version="0.1.0"
root="${name}-${version}"
dist_dir="dist"
work_dir="$(mktemp -d)"

cleanup() {
  rm -rf "${work_dir}"
}
trap cleanup EXIT

mkdir -p "${work_dir}/${root}" "${dist_dir}"

copy_path() {
  local path="$1"
  if [ -e "${path}" ]; then
    mkdir -p "${work_dir}/${root}/$(dirname "${path}")"
    cp -a "${path}" "${work_dir}/${root}/${path}"
  fi
}

copy_path LICENSE
copy_path MANIFEST.in
copy_path README.md
copy_path pyproject.toml
copy_path setup.py
copy_path src
copy_path tests
copy_path packaging

tar -C "${work_dir}" -czf "${dist_dir}/${root}.tar.gz" "${root}"
echo "Wrote ${dist_dir}/${root}.tar.gz"

