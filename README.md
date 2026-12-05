# nethost/debian

## Overview

**`nethost/debian:13`** adds Debian’s precompiled static Tini at `/usr/bin/tini` to Google’s Distroless `base-nossl-debian13`. The runtime includes glibc, root CA certificates, and time zone data. Tini runs as PID 1 by default and the image inherits the upstream time zone. It excludes libssl, shells, package managers, and debugging tools.

It can run statically linked applications and binaries that depend on the included glibc. The published base runs as root by default.

**`nethost/debian:13-slim`** is the development image. It uses the Docker Official Image for Debian 13 slim and includes Bash, APT, dpkg and Tini. The default command opens Bash under Tini. Both tags use their upstream time zone defaults.

---

## Development shell

```sh
docker run --rm -it nethost/debian:13-slim
```

For a project that needs Git and a C/C++ compiler, install them in its Dockerfile.

```dockerfile
FROM nethost/debian:13-slim@sha256:35cc81ef05be70b2da0fec8d4c8a70d70bd9732bd4fd69e4040aa846082146fc
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git build-essential \
    && rm -rf /var/lib/apt/lists/*
```

## Features of the production image

- Omitting the shell, package manager, and debugging tools reduces the runtime attack surface.
- **Cloud-native ready**: Suited for Kubernetes, serverless, CI/CD pipelines, and other production-grade deployments.

---

## Production example

This example builds the main package at the root of a Go module and runs it as UID and GID 65532 on Debian 13. Both image references pin multi-platform indexes. The runtime supports Linux on amd64, arm64/v8, arm/v7, ppc64le, s390x, and riscv64.

```dockerfile
# Stage 1: Build your app
FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS builder
WORKDIR /app
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /app/myapp .

# Stage 2: Minimal runtime
FROM nethost/debian:13@sha256:acaaabe145cc668d2224fc18a477b9fad4998e752d9870f5cf08c428ebeaf480
COPY --from=builder /app/myapp /myapp
USER 65532:65532
CMD ["/myapp"]
```

The base image sets `ENTRYPOINT ["/usr/bin/tini", "--"]`. Set an exec-form `CMD` in the application image, as shown above. Tini starts that command, forwards signals to it and reaps orphaned children. Supply a command when running the base image directly. An application image that declares its own `ENTRYPOINT` overrides the inherited Tini entrypoint.

- All application logs should be written to stdout/stderr for collection by your container platform.

---

## Notes

- The production `:13` image **does not** include shell (`sh`/`bash`), package managers (`apt`/`yum`/`apk`), or debugging utilities.
- Copy any additional shared libraries, private CA certificates, or configuration your application needs into the final image.
- For troubleshooting, consider using a debug sidecar container or ephemeral containers with your orchestrator.

---

## Recommended Use Cases

- Production deployments of statically compiled binaries (Go, Rust, C, etc.)
- Microservices requiring minimal image size and high security
- Environments with strict compliance and supply chain security requirements

---

## Publishing and verification

Running `make` displays the available commands. The default release target is `:13`. Use `VERSIONS=13-slim` to publish or verify the development image independently. Pull either tag explicitly.

Use GNU Make and Python 3.8 or later. Install the pinned SBOM validation dependency in a virtual environment before running the commands below. The schema files are included in this repository, so the regression tests run offline after installation.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Verification also uses regctl and Cosign. Publishing additionally needs Syft and write access to each destination registry. The workflow was tested with regctl 0.12.0, Cosign 3.1.6, and Syft 1.57.2.

Verify the Debian 13 index and its platform SBOMs with [keys/debian-13.pub](keys/debian-13.pub). Its SHA-256 fingerprint over DER SubjectPublicKeyInfo is `350a7d2c68f4afc312c0081e3cf9597f230b9e62876b26d64330cc8fc8d319b2`. The original [cosign.pub](cosign.pub) is available for checking historical signatures.

The default signing key path is `~/.config/cosign/nethost-debian/debian-13.key`. Supply its passphrase through `COSIGN_PASSWORD` in the release environment. You can override `COSIGN_KEY`, `VERIFY_KEY`, or `DST_REGISTRIES` on the Make command line.

```sh
make test                  # Run the offline regression tests
make process VERSIONS=13   # Publish the :13 tag
make verify VERSIONS=13    # Verify :13 in every configured registry
make process VERSIONS=13-slim
make verify VERSIONS=13-slim
```

To publish or verify a specific release, pass `EXPECTED_DIGEST=sha256:<64 lowercase hex digits>` to `make process` or `make verify`. Use the multi-platform index digest for a single Debian version.

For `:13`, the publisher verifies the upstream Distroless signature and adds one layer containing static Tini, its Debian copyright file and package status. For `:13-slim`, the publisher starts from the Docker Official Image index pinned in `scripts/images.py` and includes Debian’s Tini package in the dpkg database. To update the slim pin, compare it with the Docker Official Images metadata. Both variants select the same six Linux architectures and verify each downloaded Tini package against its pinned SHA-256. Each build uses the six architecture-specific package hashes in `scripts/tini_image.py`. On a package update, check the hashes against the corresponding Packages indexes covered by Debian’s signed Release file. [Docker Official Images metadata](https://github.com/docker-library/repo-info/blob/ff8caa7efa314cc7052d813cee786eed9c623fa2/repos/debian/remote/trixie-slim.md)

The publisher exports each finished platform manifest by digest and scans it locally with Syft. Both SBOM formats must identify the Debian Tini package at the pinned version and the platform’s package architecture. Development SBOMs must also list Bash, APT and dpkg. It signs the index and attaches SPDX and CycloneDX reports to each platform digest in every destination. Before updating the version tags, it verifies the signatures and checks that the signed reports match the reports from that scan.

Before writing to any registry, the publisher retains the built OCI layout under `RELEASE_STATE_DIR/images/<release digest hex>/` and records the verified upstream digest, derived index digest, source repository, and destination repositories in `RELEASE_STATE_DIR/debian-<tag>.json`. The directory defaults to `$XDG_STATE_HOME/nethost/debian`, or `~/.local/state/nethost/debian` when `XDG_STATE_HOME` is unset. Run releases from a single publishing host, or use the same publishing identity and state directory on all hosts. A shared filesystem must support cross-host `flock` and atomic rename. The per-tag lock file (`debian-<tag>.lock`) serializes releases of that tag.

If publishing stops partway, rerun `make process` with the same source and destinations. It resumes the pending digest even if the upstream tag has moved. A different requested digest or repository set stops the retry. On success the record is marked as published. A pending release reuses its saved OCI layout. If that layout is missing, the publisher rebuilds from the recorded upstream and checks the result against the pending digest. A fresh production build resolves the current signed Distroless upstream. A fresh development build uses the reviewed Debian slim index pin. `EXPECTED_DIGEST` pins the derived index. Complete a pending mirror-only release with the previous publisher before upgrading.

The Shanghai registry (`registry.cn-shanghai.aliyuncs.com`) rejects the empty OCI config used by Cosign 3 bundles. The publisher stores its index signature under `sha256-<index hex>.sig` and each platform's SBOM attestations under `sha256-<platform hex>.att`, using Docker media types. Keep these tags when removing old Debian versions. On registries that use `sha256-<hex>` tags to locate OCI referrers, keep those references for the current index and platforms as well.

`make verify` checks that all configured tags resolve to the expected index. It uses `EXPECTED_DIGEST` first, then the pending digest, then the last successful release. On a machine with no release record or explicit digest, it compares the mirrors with each other. In all cases, it verifies the index signature, each platform’s SPDX and CycloneDX attestations, and their transparency log records. Historical images with index-only SBOMs do not satisfy these checks.

## References

- [GoogleContainerTools/distroless (GitHub)](https://github.com/GoogleContainerTools/distroless)
- [Distroless container images: best practices (Google Cloud Blog)](https://cloud.google.com/blog/products/containers-kubernetes/introducing-distroless-container-images)

---

## License

The repository scripts are distributed under the [MIT License](LICENSE). The image contains software under its respective upstream licenses, including Debian’s Tini copyright file at `/usr/share/doc/tini/copyright`.
