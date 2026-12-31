.PHONY: test lint fuzz bench build run-gateway run-cli demo helm-lint

test:
	go test -race ./...
	opa test ./policies -v

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	opa fmt -l ./policies
	ruff check integrations examples
	diff -u policies/aegis.rego deploy/helm/aegis/files/aegis.rego

fuzz:
	go test ./internal/sanitizer -run '^$$' -fuzz FuzzSanitizeNeverPanicsAndRedacts -fuzztime 60s
	go test ./internal/policy -run '^$$' -fuzz FuzzEmbeddedNeverEscapesPrefix -fuzztime 60s

bench:
	go test ./internal/gateway -run '^$$' -bench Intercept -benchmem

helm-lint:
	helm lint deploy/helm/aegis --set secrets.jwtSecret=$$(openssl rand -hex 32) --set secrets.adminToken=$$(openssl rand -hex 32)

build:
	go build -trimpath -o bin/aegis-gateway ./cmd/gateway
	go build -trimpath -o bin/aegis-killswitch ./cmd/killswitch
	go build -trimpath -o bin/aegis-cli ./cmd/cli

run-gateway:
	AEGIS_DEV_MODE=true go run ./cmd/gateway

run-cli:
	go run ./cmd/cli

demo:
	python examples/test_agent.py
