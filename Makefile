BIN     := bin/pathprobe
PKG     := ./cmd/pathprobe
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
  -X github.com/vladimirkamayev88/pathprobe/internal/version.Version=$(VERSION) \
  -X github.com/vladimirkamayev88/pathprobe/internal/version.Commit=$(COMMIT) \
  -X github.com/vladimirkamayev88/pathprobe/internal/version.Date=$(DATE)

.PHONY: build test vet fmt clean install dist

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) $(PKG)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

install: build
	install -m 0755 $(BIN) /usr/local/bin/pathprobe

dist:
	@mkdir -p dist
	@for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
	    -o dist/pathprobe_linux_$$arch $(PKG); \
	done
	@cd dist && sha256sum pathprobe_linux_* > SHA256SUMS

clean:
	rm -rf bin dist
