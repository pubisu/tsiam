# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT="" BUILD_DATE=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/pubisu/tsiam/internal/buildinfo.Version=${VERSION} -X github.com/pubisu/tsiam/internal/buildinfo.Commit=${COMMIT} -X github.com/pubisu/tsiam/internal/buildinfo.BuildDate=${BUILD_DATE}" \
      -o /out/tsiam ./cmd
RUN mkdir /out/state

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tsiam /usr/local/bin/tsiam
# New volumes copy the owner of this directory. Without it, they'd belong to root, and nonroot couldn't write to them
COPY --from=build --chown=65532:65532 /out/state /var/lib/tsiam
# Options can come from TSIAM_* variables, or from /etc/tsiam/tsiam.yaml
ENV TSIAM_TAILSCALE_STATE_DIR=/var/lib/tsiam/tailscale \
    TSIAM_SIGNING_BUCKET=file:///var/lib/tsiam/keys
VOLUME ["/var/lib/tsiam"]
ENTRYPOINT ["/usr/local/bin/tsiam"]
CMD ["serve"]
