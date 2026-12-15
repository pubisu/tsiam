# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT="" BUILD_DATE=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/italypaleale/tsiam/internal/buildinfo.Version=${VERSION} -X github.com/italypaleale/tsiam/internal/buildinfo.Commit=${COMMIT} -X github.com/italypaleale/tsiam/internal/buildinfo.BuildDate=${BUILD_DATE}" \
      -o /out/tsiam ./cmd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tsiam /usr/local/bin/tsiam
# Options can come from TSIAM_* variables, or from /etc/tsiam/tsiam.yaml
ENV TSIAM_TAILSCALE_STATE_DIR=/var/lib/tsiam/tailscale \
    TSIAM_SIGNING_BUCKET=file:///var/lib/tsiam/keys
VOLUME ["/var/lib/tsiam"]
ENTRYPOINT ["/usr/local/bin/tsiam"]
CMD ["serve"]
