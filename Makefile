.PHONY: build samples test

build:
	@CGO_ENABLED=0 go build -ldflags "-s -w" -trimpath -o bin/go-embed-extractor main.go

# plain and stripped builds of the test programs, for trying out the tool
samples:
	@mkdir -p tests/samples
	@set -e; for os in linux windows darwin; do \
		for arch in amd64 arm64; do \
			for name in embedemo names; do \
				pkg=./tests; if [ $$name != embedemo ]; then pkg=./tests/$$name; fi; \
				out=tests/samples/$${name}_$${os}_$${arch}; \
				CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -o $$out $$pkg; \
				CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w" -o $${out}_stripped $$pkg; \
			done; \
		done; \
	done

test:
	@go test ./...
