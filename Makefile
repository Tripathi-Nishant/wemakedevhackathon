.PHONY: build test deploy destroy build-ApiFunction build-WatcherFunction

build:
	go build -o bin/tripwire ./cmd/tripwire

test:
	go test -v ./...

build-ApiFunction:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -o $(ARTIFACTS_DIR)/bootstrap ./cmd/api

build-WatcherFunction:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -o $(ARTIFACTS_DIR)/bootstrap ./cmd/watcher

deploy:
	sam build
	sam deploy --guided

destroy:
	sam delete
