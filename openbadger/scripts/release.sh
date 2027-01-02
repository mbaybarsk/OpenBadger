#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT_DIR="dist"
LDFLAGS="-s -w -X github.com/mbaybarsk/openbadger/internal/version.Version=${VERSION}"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

targets=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
  "windows amd64"
)

for target in "${targets[@]}"; do
  read -r goos goarch <<< "${target}"
  ext=""
  if [[ "${goos}" == "windows" ]]; then
    ext=".exe"
  fi

  stage_dir="${OUT_DIR}/openbadger_${VERSION}_${goos}_${goarch}"
  mkdir -p "${stage_dir}"

  echo "Building openbadger ${VERSION} for ${goos}/${goarch}..."
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
    go build -trimpath -ldflags="${LDFLAGS}" \
    -o "${stage_dir}/openbadger${ext}" ./cmd/openbadger

  cp ../LICENSE ../README.md deploy/compose/openbadger.env.example "${stage_dir}/"

  if [[ "${goos}" == "windows" ]]; then
    (cd "${OUT_DIR}" && zip -qr "openbadger_${VERSION}_${goos}_${goarch}.zip" "openbadger_${VERSION}_${goos}_${goarch}")
  else
    tar -C "${OUT_DIR}" -czf "${OUT_DIR}/openbadger_${VERSION}_${goos}_${goarch}.tar.gz" "openbadger_${VERSION}_${goos}_${goarch}"
  fi

  rm -rf "${stage_dir}"
done

(cd "${OUT_DIR}" && sha256sum *.tar.gz *.zip > SHA256SUMS.txt)
echo "Release artifacts written to ${OUT_DIR}/"
