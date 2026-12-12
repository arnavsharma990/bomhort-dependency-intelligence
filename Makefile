.PHONY: run demo offline test build

run: ## live sources
	go run ./cmd/server

demo: ## recorded facts, no network
	go run ./cmd/server -demo

offline: ## cache-only behaviour
	go run ./cmd/server -demo -offline

test:
	go test ./... -race

build:
	go build -o depintel ./cmd/server
