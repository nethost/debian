# nethost/debian

## Overview

**`nethost/debian`** mirrors Google’s Distroless `base-nossl-debian` images. The runtime includes glibc, root CA certificates, and time zone data. It excludes libssl, shells, package managers, and debugging tools.

It can run statically linked applications and binaries that depend on the included glibc. The published base runs as root by default.

---

## Features

- Omitting the shell, package manager, and debugging tools reduces the runtime attack surface.
- **Cloud-native ready**: Suited for Kubernetes, serverless, CI/CD pipelines, and other production-grade deployments.

---

## Usage Example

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
FROM nethost/debian:13@sha256:f21fdfe4ede467d9ea8a6caaec1f8381ea4502243a3e8bb1c43df80c6fbaaeae
COPY --from=builder /app/myapp /myapp
USER 65532:65532
CMD ["/myapp"]
```

- All application logs should be written to stdout/stderr for collection by your container platform.

---

## Notes

- This image **does not** include shell (`sh`/`bash`), package managers (`apt`/`yum`/`apk`), or debugging utilities.
- Copy any additional shared libraries, private CA certificates, or configuration your application needs into the final image.
- For troubleshooting, consider using a debug sidecar container or ephemeral containers with your orchestrator.

---

## Recommended Use Cases

- Production deployments of statically compiled binaries (Go, Rust, C, etc.)
- Microservices requiring minimal image size and high security
- Environments with strict compliance and supply chain security requirements

---

## Publishing and verification

Running `make` displays the available commands. `make process` publishes only the explicit Debian version tag `:13`. Pull it with `docker pull nethost/debian:13`. Omitting the tag asks Docker for `:latest`, which this project does not publish.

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
```

To publish or verify a specific release, pass `EXPECTED_DIGEST=sha256:<64 lowercase hex digits>` to `make process` or `make verify`. Use the multi-platform index digest for a single Debian version.

The publisher verifies the upstream Distroless signature and scans each platform manifest by digest. It signs the index and attaches SPDX and CycloneDX reports to each platform digest in every destination. Before updating the version tags, it verifies the signatures and checks that the signed reports match the reports from that scan.

Before writing to any registry, the publisher records the verified upstream digest, source repository, and destination repositories in `RELEASE_STATE_DIR/debian-13.json`. The directory defaults to `$XDG_STATE_HOME/nethost/debian`, or `~/.local/state/nethost/debian` when `XDG_STATE_HOME` is unset. Run releases from a single publishing host, or use the same publishing identity and state directory on all hosts. A shared filesystem must support cross-host `flock` and atomic rename. The per-version lock file (`debian-13.lock`) serializes releases.

If publishing stops partway, rerun `make process` with the same source and destinations. It resumes the pending digest even if the upstream tag has moved. A different requested digest or repository set stops the retry. On success the record is marked as published. For a subsequent release, an explicit digest must match the last published index or the current upstream `latest`.

The Shanghai registry (`registry.cn-shanghai.aliyuncs.com`) rejects the empty OCI config used by Cosign 3 bundles. The publisher stores its index signature under `sha256-<index hex>.sig` and each platform's SBOM attestations under `sha256-<platform hex>.att`, using Docker media types. Keep these tags when removing old Debian versions. On registries that use `sha256-<hex>` tags to locate OCI referrers, keep those references for the current index and platforms as well.

`make verify` checks that all configured tags resolve to the expected index. It uses `EXPECTED_DIGEST` first, then the pending digest, then the last successful release. On a machine with no release record or explicit digest, it compares the mirrors with each other. In all cases, it verifies the index signature, each platform’s SPDX and CycloneDX attestations, and their transparency log records. Historical images with index-only SBOMs do not satisfy these checks.

## References

- [GoogleContainerTools/distroless (GitHub)](https://github.com/GoogleContainerTools/distroless)
- [Distroless container images: best practices (Google Cloud Blog)](https://cloud.google.com/blog/products/containers-kubernetes/introducing-distroless-container-images)

---

## License

The repository scripts are distributed under the [MIT License](LICENSE). The mirrored image contains software under its respective upstream licenses.
