VERSIONS = 13
SRC_PREFIX = gcr.io/distroless/static-debian
BASE_SRC_PREFIX = gcr.io/distroless/base-nossl-debian
DST_REGISTRIES = \
    registry.cn-shanghai.aliyuncs.com/nethost/debian \
    docker.io/nethost/debian \
    quay.io/nethost/debian \
    ghcr.io/nethost/debian

COSIGN_KEY = $(HOME)/.config/cosign/nethost-debian/debian-13.key
VERIFY_KEY = keys/debian-13.pub
PYTHON ?= python3

export VERSIONS SRC_PREFIX BASE_SRC_PREFIX DST_REGISTRIES COSIGN_KEY VERIFY_KEY
export RELEASE_STATE_DIR EXPECTED_DIGEST

.DEFAULT_GOAL := help
.PHONY: all help prepare process verify test

all: help

help:
	@echo "make test      Run offline regression tests"
	@echo "make verify    Verify release tags, signatures and SBOMs"
	@echo "make prepare   Build and record a release locally"
	@echo "make process   Publish :13 (or select VERSIONS=13-base or 13-slim)"

prepare process verify:
	@$(PYTHON) -B scripts/images.py $@

test:
	@$(PYTHON) -B -m unittest discover -s tests -v
