.PHONY: build test deploy destroy build-ApiFunction build-WatcherFunction

build:
	go build -o bin/tripwire ./cmd/tripwire

test:
	go test -v ./...

build-ApiFunction:
ifeq ($(OS),Windows_NT)
	set GOOS=linux&& set GOARCH=arm64&& set CGO_ENABLED=0&& go build -tags lambda.norpc -o $(ARTIFACTS_DIR)\bootstrap ./cmd/api
else
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -o $(ARTIFACTS_DIR)/bootstrap ./cmd/api
endif

build-WatcherFunction:
ifeq ($(OS),Windows_NT)
	set GOOS=linux&& set GOARCH=arm64&& set CGO_ENABLED=0&& go build -tags lambda.norpc -o $(ARTIFACTS_DIR)\bootstrap ./cmd/watcher
else
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -o $(ARTIFACTS_DIR)/bootstrap ./cmd/watcher
endif

deploy:
	sam build
	sam deploy --guided

destroy:
	sam delete
