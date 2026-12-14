# SPDX-License-Identifier: AGPL-3.0-only
.PHONY: build dev test test-sdk test-clients archcheck pgverify web-build web-test secrets-check verify-all clean

BIN := bin/duckduck

build:
	@mkdir -p bin
	go build -trimpath -o $(BIN) ./cmd/duckduck

dev: web-build build
	./$(BIN) up --listen 127.0.0.1:8080 --data-dir .duckduck-data --static-dir web/dist --sandbox-dev-runc

test:
	go test -count=1 -race ./...
	$(MAKE) test-sdk
	$(MAKE) test-clients

test-sdk:
	cd sdk && GOWORK=off go test -count=1 -race ./...

test-clients:
	cd clients/go && GOWORK=off go test -count=1 -race ./...

archcheck:
	go run ./tools/archcheck -root .

pgverify:
	bash tools/pgverify/verify.sh

web-test:
	cd web && npm test

web-build:
	cd web && npm run build

secrets-check:
	betterleaks dir .

verify-all: archcheck test web-test web-build build pgverify secrets-check
	@echo "ALL DUCKDUCK VERIFICATION GATES PASSED"

clean:
	rm -rf bin .duckduck-data web/dist
