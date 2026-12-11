# ckpctl — single, airgapped, dependency-free Go binary for CKP lifecycle.
# stdlib only, CGO disabled, statically linked.

BINARY      := ckpctl
PKG         := ./cmd/ckpctl
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE        ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.buildDate=$(DATE)

GO          := go
GOFLAGS     := -trimpath
CGO_ENABLED := 0

.PHONY: all build vet test test-race fmt tidy dist clean tarball dryrun release check check-all lint lint-tool

all: vet build

build:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o dist/$(BINARY) $(PKG)

vet:
	$(GO) vet ./...

# The deterministic review gate. CI runs exactly this, and so should you before
# pushing: anything a linter can decide is decided here, the same way every
# time, so that a reviewer has nothing left to say about it.
#
# Every flag the linter needs lives in .golangci.yml, including which revision
# to compare against — so this target and the CI step cannot disagree about
# what "clean" means. Only the base revision is worth overriding, and
# check-all does exactly that.
# One home for the pinned version: .golangci-version, read here and by the CI
# workflow. Repeating it in both was the last way this gate could still produce
# the disagreement it exists to end — same config, different binary, different
# verdict (review). A mismatch FAILS rather than warns, for the same reason:
# a warning on a pre-push target is a warning nobody reads.
GOLANGCI_VERSION := $(shell cat .golangci-version)

check: lint-tool
	$(GO) build ./...
	$(GO) vet ./...
	golangci-lint run
	$(MAKE) test-race

# `make check` is the thing every contributor is told to run before pushing, so
# a missing tool has to say how to get it rather than dying on "command not
# found". Installing the binary does not touch go.mod: this module stays
# dependency-free.
lint-tool:
	@command -v golangci-lint >/dev/null 2>&1 || { \
		echo "golangci-lint is not installed. CI pins $(GOLANGCI_VERSION); install the same one:"; \
		echo "    go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)"; \
		exit 1; }
	@have=$$(golangci-lint version --short 2>/dev/null || golangci-lint --version 2>/dev/null | head -n1); \
	case "$$have" in \
		*$(patsubst v%,%,$(GOLANGCI_VERSION))*) ;; \
		*) echo "golangci-lint here is \"$$have\", but this repo pins $(GOLANGCI_VERSION) (.golangci-version)."; \
		   echo "A different version reports different things, so its verdict is not CI's:"; \
		   echo "    go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)"; \
		   exit 1 ;; \
	esac

# The whole repository, backlog included (213 findings the day this landed).
# Not blocking: this is the burn-down view and the number to watch go down.
#
# This is also the ONLY way to lint main. `check` compares against origin/main,
# so on main itself that comparison is empty and reports nothing by
# construction — a green lint step on a push to main says nothing about main
# being clean (review).
check-all:
	golangci-lint run --new-from-rev=

lint: check-all

test:
	$(GO) test ./...

# CI runs this rather than plain `make test`. A data race is the one class in
# the gate that stays invisible until it corrupts something in production, and
# the detector only finds it when the racing code actually runs.
test-race:
	$(GO) test -race ./...

fmt:
	$(GO) fmt ./...

tidy:
	$(GO) mod tidy

# Cross-compile static linux binaries (amd64 + arm64) into dist/.
dist:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o dist/$(BINARY)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o dist/$(BINARY)-linux-arm64 $(PKG)
	@echo "built:" && ls -lh dist/$(BINARY)-linux-* 2>/dev/null

# Package a self-contained airgap tarball: prebuilt binaries + examples + docs.
tarball: dist
	@mkdir -p dist/pkg
	@cp -f dist/$(BINARY)-linux-amd64 dist/$(BINARY)-linux-arm64 dist/pkg/ 2>/dev/null || true
	@cp -f README.md LICENSE dist/pkg/ 2>/dev/null || true
	@cp -rf examples dist/pkg/ 2>/dev/null || true
	@tar -C dist/pkg -czf dist/$(BINARY)-$(VERSION).tar.gz .
	@echo "packaged: dist/$(BINARY)-$(VERSION).tar.gz" && ls -lh dist/$(BINARY)-$(VERSION).tar.gz

# Quick smoke test: validate + deploy dry-run with a sample 3+3 HA inventory.
dryrun: build
	./dist/$(BINARY) deploy --prereq examples/ckp-prereqs.yaml --dry-run

# Build downloadable release binaries for all published platforms into
# dist/release/ + a SHA256SUMS file. Consumed by the GitHub release workflow,
# but runnable locally too: `make release VERSION=v0.1.0`.
RELEASE_OSARCH := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
release:
	@rm -rf dist/release && mkdir -p dist/release
	@for osarch in $(RELEASE_OSARCH); do \
	  os=$${osarch%/*}; arch=$${osarch#*/}; out=dist/release/$(BINARY)-$$os-$$arch; \
	  echo "building $$out (VERSION=$(VERSION))"; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $$out $(PKG) || exit 1; \
	done
	@cd dist/release && { command -v sha256sum >/dev/null 2>&1 && sha256sum * > SHA256SUMS || shasum -a 256 * > SHA256SUMS; }
	@echo "release artifacts:" && ls -lh dist/release/

clean:
	rm -rf dist
