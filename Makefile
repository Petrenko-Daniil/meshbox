SHELL := bash
.DEFAULT_GOAL := help

TOOLS_DIR := $(CURDIR)/.tools
GO        ?= go

GITLEAKS_VERSION      ?= v8.30.1
GOLANGCI_LINT_VERSION ?= v2.16.0

# Build profiles (README.md, ADR-0023, umbrella ADR-0035).
# Default desktop client builds carry AWG as a userspace WireGuard endpoint hop
# (gVisor netstack); a build without AWG_TAGS rejects awg entries.
AWG_TAGS    := with_wireguard,with_awg,with_gvisor
CLIENT_TAGS := with_utls,with_quic,with_xhttp,$(AWG_TAGS)
SERVER_TAGS := with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor
FULL_TAGS   := with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor,with_lx_chain
TAGS        ?= $(FULL_TAGS)

TESTFLAGS ?=

export PATH := $(TOOLS_DIR):$(PATH)

.PHONY: help hooks tools src check check-quick fmt fmt-check vet lint test test-profiles \
        test-xray secrets clean

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

hooks: ## Enable repository git hooks
	git config core.hooksPath .githooks
	@echo "hooks enabled: $$(git config core.hooksPath)"

tools: ## Install dev tools into ./.tools
	GOBIN=$(TOOLS_DIR) $(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)
	GOBIN=$(TOOLS_DIR) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

src: ## Fetch the pinned sing-box-lx / sing-quic sources and apply patches/
	@third_party/fetch.sh

check: fmt-check vet lint test secrets ## Everything CI runs

check-quick: ## Like check, with -short
	@$(MAKE) --no-print-directory check TESTFLAGS=-short

GOFILES = find . -path ./third_party -prune -o -name '*.go' -print0

fmt: ## Format Go code
	@$(GOFILES) | xargs -0 -r gofmt -s -w

fmt-check:
	@out=$$($(GOFILES) | xargs -0 -r gofmt -s -l); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet: src ## go vet
	$(GO) vet -tags '$(TAGS)' ./...

lint: src ## golangci-lint (skipped if not installed)
	@if command -v golangci-lint >/dev/null; then \
	  golangci-lint run --config .golangci.yml --build-tags '$(TAGS)' ./...; \
	else echo "lint: golangci-lint not installed (make tools), skipped"; fi

# Vision inside sing-vmess trips -race checkptr on an unsafe slice conversion,
# so tests that drive Vision (TestVision*, TestHalfClose*) run separately with
# checkptr disabled.
CHECKPTR_OFF := ^(TestVision|TestHalfClose)
test: src ## Run tests (full profile, -race)
	$(GO) test -race -count=1 $(TESTFLAGS) -tags '$(TAGS)' -skip '$(CHECKPTR_OFF)' ./...
	$(GO) test -race -count=1 $(TESTFLAGS) -tags '$(TAGS)' -gcflags=all=-d=checkptr=0 -run '$(CHECKPTR_OFF)' ./meshbox/

test-profiles: src ## Build and test every profile
	@for t in '$(CLIENT_TAGS)' '$(SERVER_TAGS)' '$(AWG_TAGS)'; do \
	  echo "profile: $$t"; $(GO) test -count=1 -short -tags "$$t" -skip '^TestVision' ./... || exit 1; done

test-xray: src ## Conformance tests against the pinned Xray (tools/fetch-xray.sh)
	@xray=$$(tools/fetch-xray.sh) || { echo "test-xray: Xray unavailable (offline?)"; exit 1; }; \
	MESHVPN_XRAY="$$xray" $(GO) test -race -count=1 $(TESTFLAGS) -tags '$(TAGS)' \
	  -gcflags=all=-d=checkptr=0 -run '^TestXray' -v ./...

secrets: ## Scan git history for secrets (gitleaks)
	@if command -v gitleaks >/dev/null; then gitleaks git --no-banner --redact --config .gitleaks.toml . ; \
	else echo "secrets: gitleaks not installed (make tools), skipped"; fi

clean: ## Remove build output
	rm -rf bin
