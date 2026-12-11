# Docker release images from the release bundle

- **Status:** Built; amd64 verified locally. Workflows not yet run on GitHub.
- **Size/zone:** small; build and release pipeline, no product or API change.
- **Requested by:** the owner, after noting that the Docker images rebuilt the
  same amd64 binaries from source.
- **Decisions:** ADRs 0001, 0006. No licensing changes.

## Problem

`docker/Dockerfile` and `docker/Dockerfile.agent` compiled Caddy, the frontend and
both Go binaries inside Docker. Release images therefore shipped binaries from a
separate build, not the checksummed bundle the native qualification checks. The
Docker build compiled the controller and agent with the Caddy contract's Go
toolchain (1.26.11) while native builds used `go.mod`'s (1.26.12). Building also
needed far more memory and time than packaging.

## Change

1. `docker/Dockerfile.release` copies `posternproxy`, `posternproxy-agent`,
   `caddy` and `checksums.txt` from an extracted Linux bundle, checks them with
   `sha256sum --check --strict`, and produces the existing runtime layout with
   `controller` and `agent` targets. Entry points, supervision, volume, ports and
   environment are unchanged.
2. `release.yml` runs Docker qualification after the Linux job and passes it that
   job's bundle artifact. Run on its own, `docker-qualification.yml` builds the
   bundle with `scripts/build.sh`, then the same Dockerfile.
3. `docker-release.yml` downloads the published bundle and release
   `checksums.txt`, verifies the bundle, then builds, smoke-tests and pushes.
4. `CADDY_GO_TOOLCHAIN` moves to go1.26.12, matching `go.mod`.
5. The source Dockerfiles remain for building from a checkout.

## Acceptance criteria

1. A release image's controller, agent and Caddy are byte-identical to the
   bundle's, and the image build fails if any bundled file mismatches its
   checksum.
2. The Docker smoke suite passes on images built this way.
3. Published images are built only from the published, checksum-verified bundle.
4. Caddy and both Go binaries are built with Go 1.26.12 on every path.

## Evidence

December 11, amd64 only, on an Ubuntu 24.04 test VM with one vCPU and 458 MiB:

- A Linux amd64 bundle was built with `scripts/build.sh` from this change; Caddy
  and the controller report `go1.26.12`.
- Both targets built in about a minute from that bundle. SHA-256 of
  `posternproxy`, `posternproxy-agent` and `caddy` inside the images matched the
  bundle files exactly.
- Appending one byte to the bundled `caddy` made the build fail at the checksum
  step.
- `scripts/docker-smoke.py` passed every check: readiness and version, agent
  enrollment and applied revision, HTTP and custom TLS traffic, agent restart,
  Caddy exit and supervisor recovery, controller replacement with persistent
  configuration, secrets and certificates.
- `go test ./internal/caddybuild` and `internal/caddybuild/build_test.sh` pass
  with the new pin.

Not run: arm64, the GitHub workflows (including the artifact handoff and the
release download in `docker-release.yml`), and the source Dockerfiles with the
new pin.
