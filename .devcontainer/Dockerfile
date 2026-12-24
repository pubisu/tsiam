# The version that CI lints with, in .github/workflows/ci.yaml
FROM golangci/golangci-lint:v2.16.0-alpine@sha256:6f57a3cf4ec1cfcfc6d7f17eaf42b139372d760baa4b4ef11323d72d0be28ad5 AS lint

FROM mcr.microsoft.com/devcontainers/go:2-1.27-trixie@sha256:74f45fc4c2abe0de9a9acdb4225ffb3e58e6b28f9af2e209afaa8920a3d3b623
# Replaces the image's own version, which comes first in PATH
COPY --from=lint /usr/bin/golangci-lint /go/bin/golangci-lint
# The name that VS Code's Go extension runs it by
RUN ln -s /go/bin/golangci-lint /usr/local/bin/golangci-lint-v2
# The image allows only its own Go release, which can be older than the one go.mod asks for. This has go download that
# one, and clears GOROOT, with which golangci-lint would still use the image's.
ENV GOTOOLCHAIN=auto GOROOT=
