COMMIT := $(shell git rev-parse --short HEAD)

all: clean proto lint test build

build:
	go build -ldflags "-s -w -X github.com/evenh/intercert/cmd.Commit=$(COMMIT)" -o dist/intercert github.com/evenh/intercert

proto:
	buf generate

test:
	go test -race github.com/evenh/intercert/...

lint:
	golangci-lint run ./...
	buf lint

clean:
	rm -rf ./dist

.PHONY: \
	all \
	build \
	proto \
	lint \
	test \
	clean
