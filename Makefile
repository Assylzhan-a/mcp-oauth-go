GO  ?= go
BIN := bin

.PHONY: all build test vet lint fmt tidy clean

all: fmt vet lint test build

build:
	$(GO) build -o $(BIN)/devissuer ./cmd/devissuer
	$(GO) build -o $(BIN)/notes-server ./cmd/notes-server

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	golangci-lint run

fmt:
	gofmt -l -w .

tidy:
	$(GO) mod tidy

clean:
	rm -rf $(BIN)
