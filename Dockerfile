# syntax=docker/dockerfile:1

FROM rust:1.90-trixie AS rust
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY CHANGELOG.md ./
COPY crates ./crates
COPY migrations ./migrations
RUN cargo build --release -p neodns-server

FROM node:24-trixie AS web
WORKDIR /web
RUN npm install -g pnpm@11.25.0
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
ENV VITE_BASE=/
RUN pnpm build

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust /src/target/release/neodns-server /usr/local/bin/neodns-server
COPY --from=web /web/dist /srv/web
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["neodns-server"]
CMD ["serve"]
