# Phase 0 spike probe. `make` builds the BPF object and the probe for the
# host architecture; `make all-arch` also cross-builds arm64 (the BPF object
# is the same for both).
ARCH_INCLUDE ?= /usr/include/$(shell uname -m)-linux-gnu
CLANG ?= clang
GO ?= go

.PHONY: build all-arch bpf clean

build: bpf
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/probe .

all-arch: bpf
	CGO_ENABLED=0 GOARCH=amd64 $(GO) build -trimpath -o bin/probe-amd64 .
	CGO_ENABLED=0 GOARCH=arm64 $(GO) build -trimpath -o bin/probe-arm64 .

bpf: bpf/probe.bpf.o

bpf/probe.bpf.o: bpf/probe.bpf.c
	$(CLANG) -O2 -g -Wall -Werror -target bpf -I$(ARCH_INCLUDE) -c $< -o $@

clean:
	rm -rf bin bpf/probe.bpf.o
