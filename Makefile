.PHONY: clean test test-e2e deps build bootstrap-tools image

HACKDIR=./hack/bin
GORELEASER_CMD=$(HACKDIR)/goreleaser
ORG ?= ca-gip
VERSION=$(shell git rev-parse --short HEAD)

$(HACKDIR):
	mkdir -p $(HACKDIR)

GORELEASER_VERSION=2.20.6
STATIC_CHECK_VERSION=0.8.2
bootstrap-tools: $(HACKDIR)
	[ "$$( $(GORELEASER_CMD) -v | sed -nE 's/GitVersion:[[:space:]]*(.*)/\1/p')" = "$(GORELEASER_VERSION)" ] || VERSION=v$(GORELEASER_VERSION) TMPDIR=$(HACKDIR) bash hack/goreleaser-install.sh
	[ "$(sed -E 's/.*\((.*)\)/\\1/' <<<$(staticcheck --version))" = "$(STATIC_CHECK_VERSION)" ] || go install honnef.co/go/tools/cmd/staticcheck@v$(STATIC_CHECK_VERSION)
	chmod +x $(HACKDIR)/goreleaser

clean:
	rm -rf vendor build/*

build: bootstrap-tools deps
	ORG=${ORG} $(GORELEASER_CMD) release --clean --snapshot

deps:
	go mod tidy
	go mod vendor
	bash hack/update-codegen.sh
	go mod tidy

test: bootstrap-tools
	go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out
	staticcheck ./...

image: build

test-e2e: 
	go test ./test/e2e/ -v -ginkgo.v
