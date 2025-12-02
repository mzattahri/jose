.PHONY: fmt lint test

GOEXPERIMENT := jsonv2
export GOEXPERIMENT

fmt:
	go fmt ./...

lint:
	golangci-lint run

test:
	go test -v ./...
