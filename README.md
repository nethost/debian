# nethost/debian

## Choose an image

| Tag | Upstream | Use it for |
| --- | --- | --- |
| `nethost/debian:13` | Google Distroless `static-debian13` | Fully statically linked programs. The image includes CA certificates and time zone data. |
| `nethost/debian:13-base` | Google Distroless `base-nossl-debian13` | Dynamically linked programs that need glibc. Supply any other shared libraries the program needs. |
| `nethost/debian:13-slim` | Docker Official Image `debian:13-slim` | Development, compilation and testing with GCC, G++, Make, standard headers, Bash, APT and dpkg. |

**Migrating an existing application:** If it uses glibc from the previous `:13`, change the final stage to `FROM nethost/debian:13-base@sha256:acaaabe145cc668d2224fc18a477b9fad4998e752d9870f5cf08c428ebeaf480`. This preserves the exact runtime and its signatures. Fully static programs can use the new `:13`. In the build stage, `readelf -lW ./myapp` shows an ELF interpreter and `readelf -dW ./myapp` lists `NEEDED` libraries when the executable requires dynamic linking.

All three images use `ENTRYPOINT ["/usr/bin/tini", "--"]` and inherit their upstream time zone. Both Distroless images run as root by default and contain a statically linked Tini. Set `USER` and an exec-form `CMD` in a downstream production image. The development image opens Bash by default. [Google Distroless image contents](https://github.com/GoogleContainerTools/distroless/blob/main/base/README.md#image-contents)

## Development shell

```sh
docker run --rm -it nethost/debian:13-slim
```

To build and test a checkout with a Makefile, run the development image from the project directory. The following command runs as the caller's UID and GID so that build outputs belong to that user.

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src nethost/debian:13-slim make test
```

For a multi-stage build, install the project's extra dependencies in the development stage. This example assumes a Makefile that builds a statically linked executable at `build/myapp` and provides a `test` target.

```dockerfile
FROM nethost/debian:13-slim@sha256:a9a90a1cd627c1878ba8d98638d545fd28533d1fe3301d1acd4277e7171d91ff AS build
WORKDIR /src
COPY . .
RUN make && make test

FROM nethost/debian:13@sha256:01ca23af44019ebd864aa92e5fdf6663a754de564065c1a719396cefdbae7992
COPY --from=build /src/build/myapp /usr/local/bin/myapp
USER 65532:65532
CMD ["/usr/local/bin/myapp"]
```

If the project needs another package, install it as root in the build stage. For example, use `RUN apt-get update && apt-get install -y --no-install-recommends pkg-config && rm -rf /var/lib/apt/lists/*`. For a dynamically linked program, use `:13-base` in the final stage. For example, a C++ application may also require `libstdc++.so.6` and `libgcc_s.so.1`. Pin both image references by digest for reproducible application builds.

## Static Go application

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
FROM nethost/debian:13@sha256:01ca23af44019ebd864aa92e5fdf6663a754de564065c1a719396cefdbae7992
COPY --from=builder /app/myapp /myapp
USER 65532:65532
CMD ["/myapp"]
```

Tini starts the application, forwards signals and reaps orphaned children. Supply an application command when running either Distroless base directly. Both runtimes omit shells, package managers and debugging tools.

## Publishing and verification

Running `make` displays the available commands. The default release target is `:13`. Select `VERSIONS=13-base` for the glibc runtime or `VERSIONS=13-slim` for the development image. Each tag has its own release record and lock.

Use GNU Make and Python 3.8 or later. Install the pinned SBOM validation dependency in a virtual environment before running the commands below. The schema files are included in this repository, so the regression tests run offline after installation.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Verification also uses regctl and Cosign. Publishing additionally needs Syft and write access to each destination registry. The workflow was tested with regctl 0.12.0, Cosign 3.1.6, and Syft 1.57.2. Building `:13-slim` also requires a Docker engine able to run all six Linux targets (native or via binfmt), or Apple Container on an Apple Silicon Mac. The Apple Container build uses temporary Linux VMs for target execution.

Verify the Debian 13 index and its platform SBOMs with [keys/debian-13.pub](keys/debian-13.pub). Its SHA-256 fingerprint over DER SubjectPublicKeyInfo is `350a7d2c68f4afc312c0081e3cf9597f230b9e62876b26d64330cc8fc8d319b2`. The original [cosign.pub](cosign.pub) is available for checking historical signatures.

The default signing key path is `~/.config/cosign/nethost-debian/debian-13.key`. Supply its passphrase through `COSIGN_PASSWORD` in the release environment. You can override `COSIGN_KEY`, `VERIFY_KEY`, or `DST_REGISTRIES` on the Make command line.

```sh
make test                  # Run the offline regression tests
make process VERSIONS=13   # Publish the :13 tag
make verify VERSIONS=13    # Verify :13 in every configured registry
make process VERSIONS=13-base   # Publish the glibc runtime
make verify VERSIONS=13-base
make prepare VERSIONS=13-slim   # Build locally and record the candidate digest
# Set DIGEST to the sha256 value printed by make prepare
make process VERSIONS=13-slim EXPECTED_DIGEST="${DIGEST:?set the prepared digest}"
make verify VERSIONS=13-slim
```

Run the compiler smoke test against the finished image on the current platform.

```sh
docker run --rm -i nethost/debian:13-slim sh -s < tests/smoke-slim.sh
```

To publish or verify a specific release, pass `EXPECTED_DIGEST=sha256:<64 lowercase hex digits>` to `make process` or `make verify`. Use the multi-platform index digest for a single Debian version.

For `:13` and `:13-base`, the publisher verifies the selected Google Distroless index signature and adds static Tini, its Debian copyright file and its package status record. For `:13-slim`, it uses the Docker Official Image index pinned in `scripts/images.py`. It installs Tini in the package database, then installs Debian's `build-essential` package with APT on each target architecture. The build checks Debian's signed snapshot metadata against a pinned SHA-256, compiles C and C++ programs, and runs both. The finished image keeps the official base's normal APT sources for downstream installs.

All three variants select the same six Linux architectures and verify each downloaded Tini package against its pinned SHA-256 in `scripts/tini_image.py`. When updating the development base, compare the index digest with Docker Official Images metadata. When updating packages, verify their hashes against Debian's signed release metadata. [Docker Official Images metadata](https://github.com/docker-library/repo-info/blob/ff8caa7efa314cc7052d813cee786eed9c623fa2/repos/debian/remote/trixie-slim.md)

The publisher exports each finished platform manifest by digest and scans it locally with Syft. Both SBOM formats must identify the Debian Tini package at the pinned version and the platform’s package architecture. Each Distroless SBOM must identify Debian base-files. The publisher checks that `:13-base` contains the target architecture’s Debian libc6 and that `:13` has no libc6 entry. Development SBOMs must also identify the Debian packages for GCC, G++, Make, libc development headers, Bash, APT and dpkg for the target architecture. It signs the index and attaches SPDX and CycloneDX reports to each platform digest in every destination. Before updating the version tags, it verifies the signatures and checks that the signed reports match the reports from that scan.

`make prepare` performs the local build and records the candidate for inspection. Pass the recorded digest to `make process` to publish exactly that artifact. Before writing to any registry, the publisher retains the built OCI layout under `RELEASE_STATE_DIR/images/<release digest hex>/` and records the verified upstream digest, derived index digest, source repository, and destination repositories in `RELEASE_STATE_DIR/debian-<tag>.json`. The directory defaults to `$XDG_STATE_HOME/nethost/debian`, or `~/.local/state/nethost/debian` when `XDG_STATE_HOME` is unset. Run releases from a single publishing host, or use the same publishing identity and state directory on all hosts. A shared filesystem must support cross-host `flock` and atomic rename. The per-tag lock file (`debian-<tag>.lock`) serializes releases of that tag.

If publishing stops partway, rerun `make process` with the same source and destinations. It resumes the pending digest even if the upstream tag has moved. A different requested digest or repository set stops the retry. On success the record is marked as published. A pending release reuses its saved OCI layout. If that layout is missing, the publisher rebuilds from the recorded upstream and checks the result against the pending digest. A fresh production build resolves the current signed Distroless upstream. A fresh development build uses the reviewed Debian slim index pin. `EXPECTED_DIGEST` pins the derived index. Complete a pending mirror-only release with the previous publisher before upgrading.

The Shanghai registry (`registry.cn-shanghai.aliyuncs.com`) rejects the empty OCI config used by Cosign 3 bundles. The publisher stores its index signature under `sha256-<index hex>.sig` and each platform's SBOM attestations under `sha256-<platform hex>.att`, using Docker media types. Keep these tags when removing old Debian versions. On registries that use `sha256-<hex>` tags to locate OCI referrers, keep those references for the current index and platforms as well.

`make verify` checks that all configured tags resolve to the expected index. It uses `EXPECTED_DIGEST` first, then the pending digest, then the last successful release. On a machine with no release record or explicit digest, it compares the mirrors with each other. In all cases, it verifies the index signature, each platform’s SPDX and CycloneDX attestations, and their transparency log records. Historical images with index-only SBOMs do not satisfy these checks.

## References

- [Docker Official Image for Debian and its slim tags](https://github.com/docker-library/docs/blob/master/debian/README.md#supported-tags-and-respective-dockerfile-links)
- [GoogleContainerTools/distroless (GitHub)](https://github.com/GoogleContainerTools/distroless)
- [Distroless container images: best practices (Google Cloud Blog)](https://cloud.google.com/blog/products/containers-kubernetes/introducing-distroless-container-images)

---

## License

The repository scripts are distributed under the [MIT License](LICENSE). The image contains software under its respective upstream licenses, including Debian’s Tini copyright file at `/usr/share/doc/tini/copyright`.
