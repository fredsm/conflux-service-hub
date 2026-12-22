.PHONY: build test vet check
build:
	go build -o bin/conflux ./cmd/conflux
	go build -o bin/conflux-updater ./cmd/conflux-updater
	go build -o bin/conflux-agent ./cmd/conflux-agent
test:
	go test -race ./...
vet:
	go vet ./...
check: test vet build
