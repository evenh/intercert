COMMIT := $(shell git rev-parse --short HEAD)

all: clean deps proto lint test build

deps:
	go mod download

build:
	go build -ldflags "-s -w -X github.com/evenh/intercert/cmd.Commit=$(COMMIT)" -o dist/intercert github.com/evenh/intercert

proto:
	@ if ! which buf > /dev/null; then \
		echo "error: buf not installed" >&2; \
		exit 1; \
	fi
	buf generate

test:
	go test -race github.com/evenh/intercert/...

lint:
	golangci-lint run ./...
	buf lint

clean:
	rm -rf ./dist
	go clean -i github.com/evenh/intercert/...

.PHONY: \
	all \
	deps \
	build \
	proto \
	lint \
	test \
	clean
