GO ?= go
DEVICE_APP_DIR = cmd/tkey-hybrid-ssh-agent/device-app

.PHONY: all verify-checksum test clean
all: build/tkey-hybrid-ssh-agent

build/tkey-hybrid-ssh-agent: go.mod go.sum $(wildcard cmd/tkey-hybrid-ssh-agent/*.go) $(DEVICE_APP_DIR)/tkey-hybrid-signer.bin | verify-checksum
	mkdir -p build
	$(GO) build -o $@ ./cmd/tkey-hybrid-ssh-agent

verify-checksum:
	cd $(DEVICE_APP_DIR) && shasum -a 256 -c tkey-hybrid-signer.bin.sha256

test:
	$(GO) test ./...

clean:
	rm -rf build
