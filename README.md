# nethost/debian

## Overview

**`nethost/debian`** mirrors Google’s Distroless `base-nossl-debian` images. The runtime includes glibc, root CA certificates, and time zone data. It excludes libssl, shells, package managers, and debugging tools.

It is designed for running statically compiled applications (such as Go or Rust binaries) in secure, lightweight, and modern cloud-native environments.

---

## Features

- **Maximum security**: No shell, no package manager, no debugging tools – reduces attack surface and vulnerabilities.
- **Cloud-native ready**: Suited for Kubernetes, serverless, CI/CD pipelines, and other production-grade deployments.

---

## Usage Example

This example builds a static Go binary and runs it on Debian 13.

```dockerfile
# Stage 1: Build your app
FROM golang:1.21 AS builder
WORKDIR /app
COPY . .
RUN CGO_ENABLED=0 go build -o myapp

# Stage 2: Minimal runtime
FROM nethost/debian:13
COPY --from=builder /app/myapp /myapp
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

`make process` defaults to Debian 13. Existing tags for Debian 10, 11, and 12 are archives.

The offline tests need GNU Make and Python 3.8 or later. Verification also uses regctl and Cosign. Publishing additionally needs Syft and write access to each destination registry. The workflow was tested with regctl 0.12.0, Cosign 3.1.6, and Syft 1.57.2.

Debian 13 uses a new release signing key. Verify the index and its platform SBOMs with [keys/debian-13.pub](keys/debian-13.pub). Its SHA-256 fingerprint over DER SubjectPublicKeyInfo is `350a7d2c68f4afc312c0081e3cf9597f230b9e62876b26d64330cc8fc8d319b2`. The previous private key was lost. The archived Debian 10–12 images retain their signatures and their original verification key, [cosign.pub](cosign.pub).

The default signing key path is `~/.config/cosign/nethost-debian/debian-13.key`. Supply its passphrase through `COSIGN_PASSWORD` in the release environment. Override `COSIGN_KEY`, `VERIFY_KEY`, `VERSIONS`, or `DST_REGISTRIES` on the Make command line as needed.

```sh
make test      # Run the offline regression tests
make process   # Publish to the configured registries
make verify    # Read-only verification of the configured release tags
```

For each version, the publisher verifies the upstream Distroless signature and scans each platform manifest by digest. It signs the index and attaches structured SPDX and CycloneDX reports to each platform digest in every destination. Once verification succeeds in all destinations, it updates the version tags. If a registry fails during the final tag updates, rerun the release and use `make verify` to check that all mirrors resolve to the same index.

The Shanghai registry (`registry.cn-shanghai.aliyuncs.com`) rejects the empty OCI config used by Cosign 3 bundles. For this registry, the publisher stores signatures and attestations using legacy tags and Docker media types.

`make verify` checks the index signature, both SBOM attestations for every platform, and their transparency log records. Historical images with index-only SBOMs do not satisfy these checks.

## References

- [GoogleContainerTools/distroless (GitHub)](https://github.com/GoogleContainerTools/distroless)
- [Distroless container images: best practices (Google Cloud Blog)](https://cloud.google.com/blog/products/containers-kubernetes/introducing-distroless-container-images)

---

## License

The repository scripts are distributed under the [MIT License](LICENSE). The mirrored image contains software under its respective upstream licenses.
