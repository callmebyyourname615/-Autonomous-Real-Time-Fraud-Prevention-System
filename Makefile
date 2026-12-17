.PHONY: build run test
build:
	mkdir -p bin artifacts
	python3 apps/fraud-ai/baseline.py > artifacts/replay.json
	go run ./apps/fraud-worker < artifacts/replay.json > artifacts/features.tmp
	mv artifacts/features.tmp artifacts/features.json
	go build -o bin/gateway ./apps/fraud-gateway
	npm run build

run: build
	@./bin/gateway & gateway=$$!; \
	trap 'kill "$$gateway" 2>/dev/null || true' EXIT; \
	sleep 1; kill -0 "$$gateway" && node apps/fraud-api/dist/main.js

test: build
	go test ./...
	go vet ./...
	python3 -m unittest discover -s apps/fraud-ai
	python3 tests/smoke.py
