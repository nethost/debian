VERSIONS = 13
SRC_PREFIX = gcr.io/distroless/base-nossl-debian
DST_REGISTRIES = \
    registry.cn-shanghai.aliyuncs.com/nethost/debian \
    docker.io/nethost/debian \
    quay.io/nethost/debian \
    ghcr.io/nethost/debian

COSIGN_KEY = $(HOME)/.config/cosign/nethost-debian/debian-13.key
VERIFY_KEY = keys/debian-13.pub
PYTHON ?= python3

export VERSIONS SRC_PREFIX DST_REGISTRIES COSIGN_KEY VERIFY_KEY

.PHONY: all process verify test

all: process

process verify:
	@$(PYTHON) -B scripts/images.py $@

test:
	@$(PYTHON) -B -m unittest discover -s tests -v
