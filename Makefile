SHELL := /usr/bin/env bash
export PATH := /opt/homebrew/bin:/usr/local/go/bin:$(HOME)/.cargo/bin:$(PATH)

ARCH ?= amd64
HOST ?=
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)

ifeq ($(ARCH),arm64)
  RUST_TARGET := aarch64-unknown-linux-musl
  GO_ARCH := arm64
else ifeq ($(ARCH),aarch64)
  RUST_TARGET := aarch64-unknown-linux-musl
  GO_ARCH := arm64
else
  RUST_TARGET := x86_64-unknown-linux-musl
  GO_ARCH := amd64
endif

.PHONY: help test build deploy deploy-reinstall deploy-web hygiene clean

help:
	@echo "OatProxy development targets:"
	@echo "  make test                         Run Rust + Go + shell checks"
	@echo "  make build [ARCH=amd64|arm64]     Cross-compile static oatop & oatctl to src/dist/"
	@echo "  make deploy HOST=<ssh-host>       Build, sync binaries/web, and restart monitor/web"
	@echo "  make deploy-reinstall HOST=<host> Full sync + remote 'oatctl install'"
	@echo "  make deploy-web HOST=<ssh-host>   Sub-second HTML/CSS/JS hot-reload sync"
	@echo "  make hygiene                      Check repo for leaked secrets, keys, or personal refs"

test:
	@bash -n install.sh && bash -n scripts/deploy.sh
	@cd src/oatop && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
	@cd src/oatctl && go mod verify && go vet ./... && go test -count=1 ./...

build: test
	@mkdir -p src/dist
	@cd src/oatop && cargo clippy --locked --target $(RUST_TARGET) -- -D warnings && cargo build --locked --target $(RUST_TARGET) --release && install -m 0755 target/$(RUST_TARGET)/release/oatop ../dist/oatop
	@cd src/oatctl && GOOS=linux GOARCH=$(GO_ARCH) CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$(VERSION)" -o ../dist/oatctl .
	@cd src/dist && (sha256sum oatop oatctl 2>/dev/null || shasum -a 256 oatop oatctl) > SHA256SUMS
	@ls -lh src/dist/oatop src/dist/oatctl src/dist/SHA256SUMS

deploy:
	@test -n "$(HOST)" || (echo "Usage: make deploy HOST=<ssh-host>" >&2; exit 2)
	@./scripts/deploy.sh "$(HOST)"

deploy-reinstall:
	@test -n "$(HOST)" || (echo "Usage: make deploy-reinstall HOST=<ssh-host>" >&2; exit 2)
	@./scripts/deploy.sh "$(HOST)" --reinstall

deploy-web:
	@test -n "$(HOST)" || (echo "Usage: make deploy-web HOST=<ssh-host>" >&2; exit 2)
	@./scripts/deploy.sh "$(HOST)" --web-only

hygiene:
	@! grep -rniE 'BEGIN (EC )?PRIVATE KEY|BEGIN CERTIFICATE|-----BEGIN' --exclude=Makefile --exclude-dir=target --exclude-dir=dist --exclude-dir=.git .
	@echo "HYGIENE_OK"

clean:
	@rm -rf src/dist
