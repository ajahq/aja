# Developer shortcuts. Each target runs an existing command.
# The test, lint and e2e targets use scripts/check.sh, which runs Go in Docker.

.DEFAULT_GOAL := help
.PHONY: help build test lint e2e fmt compose-up compose-down

COMPOSE := docker compose -f deploy/compose/docker-compose.yaml
# The compose containers run as your user, so the files they make are yours.
COMPOSE_ENV := AJA_UID=$(shell id -u) AJA_GID=$(shell id -g)

help: ## Show this list
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

build: ## Build the aja binary into ./aja
	go build -mod=vendor -o aja ./cmd/aja

test: ## Run the full gate: gofmt, vet, go test and race tests
	scripts/check.sh full

lint: ## Run staticcheck, eslint, prettier and the task-ID check
	scripts/check.sh lint

e2e: ## Run the browser tests (Playwright)
	scripts/check.sh e2e

fmt: ## Format the Go code
	gofmt -w cmd internal

compose-up: ## Start aja with Docker Compose (see deploy/compose/README.md)
	$(COMPOSE_ENV) $(COMPOSE) up

compose-down: ## Stop the Compose containers (the state volume stays)
	$(COMPOSE_ENV) $(COMPOSE) down
