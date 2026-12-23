.PHONY: build run tidy vet test docker clean

BIN := bin/feishu-oidc
PKG := ./cmd/feishu-oidc

build:
	@mkdir -p bin
	go build -trimpath -ldflags="-s -w" -o $(BIN) $(PKG)

run: build
	./$(BIN) -config configs/config.yaml

tidy:
	go mod tidy

vet:
	go vet ./...

test:
	go test ./...

docker:
	docker build -t feishu-oidc:dev .

compose-up:
	docker compose up --build -d

compose-down:
	docker compose down

clean:
	rm -rf bin dist data/keys
