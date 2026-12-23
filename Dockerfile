FROM ghcr.io/rust-lang/rust:1.99-alpine3.24 AS wasm-builder
RUN apk add --no-cache brotli binaryen && \
    rustup target add wasm32-unknown-unknown && \
    cargo install wasm-bindgen-cli --version 0.2.128 --locked
WORKDIR /src/wasm
COPY wasm/Cargo.toml wasm/Cargo.lock ./
COPY wasm/src ./src
RUN cargo build --locked --release --target wasm32-unknown-unknown && \
    wasm-bindgen --target web --no-typescript --force-enable-abort-handler --out-name crypto \
        --out-dir /wasm_out/ \
        target/wasm32-unknown-unknown/release/whisper_crypto.wasm && \
    wasm-opt --enable-exception-handling -Os /wasm_out/crypto_bg.wasm -o /wasm_out/crypto_bg.wasm && \
    gzip -9 -k -f /wasm_out/crypto_bg.wasm && \
    brotli -9 -k -f /wasm_out/crypto_bg.wasm

FROM mirror.gcr.io/library/golang:1.27-alpine3.24 AS go-base
RUN apk add --no-cache ca-certificates musl-dev g++

FROM go-base AS runtime-files
RUN mkdir -p /runtime/etc/ssl/certs /runtime/home/whisper /runtime/data /runtime/tmp && \
    cp /etc/ssl/certs/ca-certificates.crt /runtime/etc/ssl/certs/ca-certificates.crt && \
    printf 'whisper:x:1000:1000:Whisper:/home/whisper:/sbin/nologin\n' > /runtime/etc/passwd && \
    printf 'whisper:x:1000:\n' > /runtime/etc/group && \
    chown -R 1000:1000 /runtime/home/whisper /runtime/data /runtime/tmp && \
    chmod 1777 /runtime/tmp

FROM go-base AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
RUN CGO_ENABLED=1 go build -mod=readonly \
        -tags "osusergo,netgo,sqlite_omit_load_extension" \
        -trimpath \
        -ldflags='-s -w -linkmode external -extldflags "-static"' \
        -o whisper ./cmd/server/main.go

FROM scratch
ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/nckslvrmn/whisper
LABEL org.opencontainers.image.title="Whisper" \
      org.opencontainers.image.description="End-to-end encrypted secret sharing with WebAssembly-powered client-side encryption" \
      org.opencontainers.image.source="$SOURCE" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.licenses="MIT"
ENV HOME=/home/whisper
ENV TMPDIR=/tmp
COPY --from=runtime-files /runtime/ /
COPY web/ /web/
COPY --from=wasm-builder /wasm_out/ /web/static/
COPY --from=go-builder --chmod=0755 /src/whisper /whisper
USER 1000:1000

EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/whisper", "-healthcheck"]
ENTRYPOINT ["/whisper"]
