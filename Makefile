.PHONY: build samples test

build:
	@CGO_ENABLED=0 go build -ldflags "-s -w" -trimpath -o bin/go-embed-extractor main.go

samples:
	@CGO_ENABLED=0 GOOS=darwin go build -ldflags "-s -w" -trimpath -o tests/embedemo_macho tests/embedemo.go
	@CGO_ENABLED=0 GOOS=linux go build -ldflags "-s -w" -trimpath -o tests/embedemo_elf tests/embedemo.go
	@CGO_ENABLED=0 GOOS=windows go build -ldflags "-s -w" -trimpath -o tests/embedemo_pe tests/embedemo.go

test:
	@go test ./...
