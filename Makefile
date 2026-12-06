.PHONY: test build run-gateway run-cli demo

test:
	go test -v -race ./...

build:
	go build -o bin/aegis-gateway ./cmd/gateway
	go build -o bin/aegis-killswitch ./cmd/killswitch
	go build -o bin/aegis-cli ./cmd/cli

run-gateway:
	go run ./cmd/gateway

run-cli:
	go run ./cmd/cli

demo:
	python examples/test_agent.py
