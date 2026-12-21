.PHONY: build test vet integration clean

BINARY := bin/routerctl
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)

build:
	@mkdir -p bin
	go build -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/routerctl

vet:
	go vet ./...

test: vet
	go test -race -v ./...

validate-examples: build
	./$(BINARY) validate -f examples/minimal.yaml
	./$(BINARY) validate -f examples/homelab-full.yaml

integration:
	@test -n "$(ROUTERCTL_INTEGRATION_HOST)" || (echo "Set ROUTERCTL_INTEGRATION_HOST=<router-ip>" && exit 1)
	go test -tags=integration -v ./internal/sshros

clean:
	rm -rf bin dist
