# syntax = docker/dockerfile:experimental

# Copyright 2020-2026 the Pinniped contributors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

FROM golang:1.27.5-bookworm as build-env
WORKDIR /work
COPY . .
ARG GOPROXY

# Set this if you would like to enable Go's built-in FIPS compliance module.
# E.g. GOFIPS140=certified or GOFIPS140=v1.0.0
# See https://go.dev/doc/security/fips140 for details.
ARG GOFIPS140=off

# Set this to any non-empty value (e.g. "yes") to make the pinniped CLI binary default to
# GODEBUG=fips140=only, by adding a "//go:debug fips140=only" directive to its main package
# at build time. This overrides the GODEBUG=fips140=on default that GOFIPS140 implies.
# A GODEBUG env var set at runtime would still take precedence over this compiled-in default.
# This only affects the CLI binary, not the integration test binary.
# See https://go.dev/doc/godebug and https://go.dev/doc/security/fips140 for details.
ARG CLI_GODEBUG_FIPS140_ONLY=""

RUN \
  --mount=type=cache,target=/cache/gocache \
  --mount=type=cache,target=/cache/gomodcache \
  mkdir out && \
  export GOCACHE=/cache/gocache && \
  export GOMODCACHE=/cache/gomodcache && \
  export GOOS=linux && \
  export GOARCH=amd64 && \
  if [ -n "$CLI_GODEBUG_FIPS140_ONLY" ]; then \
    printf '//go:debug fips140=only\npackage main\n' > cmd/pinniped/zz_godebug_fips140_only.go; \
  fi && \
  CGO_ENABLED=0 GOFIPS140=$GOFIPS140 go build -v -ldflags "$(hack/get-ldflags.sh)" -o out/pinniped ./cmd/pinniped && \
  rm -f cmd/pinniped/zz_godebug_fips140_only.go && \
  CGO_ENABLED=1 GOFIPS140=$GOFIPS140 go test -c -vet=off -race ./test/integration -o out/pinniped-integration-test  # need cgo for race detector

FROM scratch
COPY --from=build-env /work/out/ /usr/local/bin/
