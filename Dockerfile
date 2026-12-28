# The Community Edition: `lyntway up` in a container.
#
#   docker build -f deploy/ce/Dockerfile -t lyntway-ce .        # from this repository
#   docker build -t lyntway-ce .                               # from the public one, where this is ./Dockerfile
#   docker run --rm -p 127.0.0.1:8080:8080 -v lyntway:/data lyntway-ce
#
# Two binaries and nothing else: lyntway (the gateway) and lyntway-verify
# (so a receipt can be checked inside the container as well as off it).
# The module has no third-party dependencies, so there is no download step
# to trust, and no frontend build: the receipts UI is embedded in the binary.
#
# Inside a container the gateway has to bind 0.0.0.0, and nothing in here
# can tell how the port was published. So it is never open: with no
# LYNTWAY_TOKEN, a token is generated on first start, kept 0600 in /data,
# and printed once in `docker logs`; every request then needs it. This
# image used to set LYNTWAY_ALLOW_REMOTE=1, which made an unauthenticated
# relay that served receipts and exports to anybody who could reach the
# port, and reached the host's own model servers through
# host.docker.internal (review, 23 Dec 2026).

FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0
ARG VERSION=dev
# The image runs the tests it ships, as the hosted image does: a gateway
# whose governing path fails its own tests must not become an image.
RUN go test ./govern/ ./guardrail/ ./receipt/ ./detect/ ./tokenize/ ./cmd/lyntway-verify/ \
 && go test -run 'TestCE|TestProxy' ./cmd/lyntway/ \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/lyntway ./cmd/lyntway \
 && go build -trimpath -ldflags "-s -w" -o /out/lyntway-verify ./cmd/lyntway-verify \
 && mkdir -p /out/data /out/doc \
 && cp LICENSE /out/doc/ \
 && if [ -f THIRD_PARTY_NOTICES.md ]; then cp THIRD_PARTY_NOTICES.md /out/doc/; \
    else cp scripts/mirror-files/THIRD_PARTY_NOTICES.md /out/doc/; fi

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lyntway /out/lyntway-verify /usr/local/bin/
# The licence and the notices Go's licence asks a binary distribution to
# carry. At the root in the public repository; in this one the notices are
# kept with the other files the mirror publishes, hence the fallback above.
COPY --from=build /out/doc /usr/share/doc/lyntway
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV LYNTWAY_LISTEN=0.0.0.0:8080 \
    LYNTWAY_DATA=/data \
    LYNTWAY_UPSTREAMS=ollama=http://host.docker.internal:11434,lm-studio=http://host.docker.internal:1234 \
    HOME=/data
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/lyntway", "up"]
