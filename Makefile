VERSION ?= dev
# Go Cryptographic Module v1.26.0, CMVP certificate #5581: builds use it in FIPS 140-3 mode by default.
# The Dockerfile sets the same version.
GOFIPS140 ?= v1.26.0-cd900eea
export GOFIPS140
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
LDFLAGS := -s -w \
	-X github.com/pubisu/tsiam/internal/buildinfo.Version=$(VERSION) \
	-X github.com/pubisu/tsiam/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/pubisu/tsiam/internal/buildinfo.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

.PHONY: build test test-race vet lint vulncheck docker

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o .bin/tsiam ./cmd

test:
	go test ./...

test-race:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

vulncheck:
	go tool govulncheck ./...

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t tsiam:$(VERSION) .
