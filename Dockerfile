# syntax=docker/dockerfile:1.7

# Stage 1: Build Rust oatop (low-memory traffic collector + interactive TUI)
FROM rust:1-bookworm AS rust-builder
WORKDIR /build/oatop
COPY src/oatop/Cargo.toml src/oatop/Cargo.lock ./
COPY src/oatop/src ./src
RUN cargo build --locked --release

# Stage 2: Build unified Go oatctl (web dashboard + kernel manager + supervisor + setup)
FROM golang:1-bookworm AS go-builder
WORKDIR /build/oatctl
COPY src/oatctl/go.mod src/oatctl/go.sum ./
RUN go mod download
COPY src/oatctl ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/oatctl .

# Stage 3: Minimal Debian runtime (zero curl/jq/openssl/tar/iproute2 dependencies!)
FROM debian:bookworm-slim AS runtime
ARG PREINSTALL_KERNELS=true
ARG GITHUB_TOKEN=""

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV OAT_HOME=/oat-proxy \
    OAT_DOCKER=1 \
    OAT_RUNTIME_DIR=/run/oat-monitor \
    OAT_KERNEL_SOCK=/run/oat-kernel/switch.sock

WORKDIR /oat-proxy
RUN mkdir -p /oat-proxy/bin/concord /oat-proxy/config/proxy /oat-proxy/config/web \
             /oat-proxy/state /run/oat-monitor /run/oat-kernel

COPY --from=rust-builder /build/oatop/target/release/oatop /oat-proxy/bin/oatop
COPY --from=go-builder /out/oatctl /oat-proxy/bin/oatctl

RUN chmod 0755 /oat-proxy/bin/oatop /oat-proxy/bin/oatctl \
    && ln -sfn oatctl /oat-proxy/bin/oatweb \
    && ln -sfn oatctl /oat-proxy/bin/oatkernel \
    && ln -sfn oatctl /oat-proxy/bin/oat-supervisor \
    && ln -sfn /oat-proxy/bin/oatop /usr/local/bin/oatop \
    && ln -sfn /oat-proxy/bin/oatctl /usr/local/bin/oatctl \
    && ln -sfn /oat-proxy/bin/oatweb /usr/local/bin/oatweb \
    && ln -sfn /oat-proxy/bin/oatkernel /usr/local/bin/oatkernel \
    && ln -sfn /oat-proxy/bin/concord/concord /usr/local/bin/concord \
    && ln -sfn /oat-proxy/bin/mihomo /usr/local/bin/mihomo \
    && ln -sfn /oat-proxy/bin/sing-box /usr/local/bin/sing-box

# Optionally bake latest upstream proxy kernels into the image for instant startup
RUN if [ "$PREINSTALL_KERNELS" = "true" ]; then \
      GITHUB_TOKEN="$GITHUB_TOKEN" /oat-proxy/bin/oatctl kernel update all --no-restart; \
    fi

VOLUME ["/oat-proxy/config", "/oat-proxy/state"]
EXPOSE 8443/tcp 8443/udp 443/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD /oat-proxy/bin/oatop --json >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/oat-proxy/bin/oatctl", "supervisor"]
