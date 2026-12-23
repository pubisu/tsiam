FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT="" BUILD_DATE=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The FIPS 140-3 validated module that the Makefile's builds use too
ENV GOFIPS140=v1.26.0-cd900eea
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/pubisu/tsiam/internal/buildinfo.Version=${VERSION} -X github.com/pubisu/tsiam/internal/buildinfo.Commit=${COMMIT} -X github.com/pubisu/tsiam/internal/buildinfo.BuildDate=${BUILD_DATE}" \
      -o /out/tsiam ./cmd
RUN mkdir /out/state

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/tsiam /usr/local/bin/tsiam
# New volumes copy the owner of this directory. Without it, they'd belong to root, and nonroot couldn't write to them
COPY --from=build --chown=65532:65532 /out/state /var/lib/tsiam
# Options can come from TSIAM_* variables, or from /etc/tsiam/tsiam.yaml
ENV TSIAM_TAILSCALE_STATE_DIR=/var/lib/tsiam/tailscale \
    TSIAM_SIGNING_BUCKET=file:///var/lib/tsiam/keys
VOLUME ["/var/lib/tsiam"]
ENTRYPOINT ["/usr/local/bin/tsiam"]
CMD ["serve"]
