APP_NAME=tenant-management

.PHONY: build run test vet fmt migrate-up migrate-down seed docker-up docker-down

build:
	go build ./...
run:
	go run ./cmd/api
seed:
	go run ./cmd/seed
test:
	go test ./...
vet:
	go vet ./...
fmt:
	gofmt -w .
migrate-up:
	docker compose run --rm migrate
docker-up:
	docker compose up -d --build
docker-down:
	docker compose down
