.PHONY: build test vet check
build:
	go build -o bin/conflux ./cmd/conflux
test:
	go test -race ./...
vet:
	go vet ./...
check: test vet build
