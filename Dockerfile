# smp-rs — SMP relay + NTF reference server
# Build:  docker build -t smp-rs .
# Run:    see docs/DEPLOYMENT.md and docker-compose.yml
FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release --bin smp-server --bin ntf-server

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system -u 10001 -m -d /var/lib/smprs smprs \
 && install -d -o smprs -g smprs -m 0700 /data
COPY --from=build /src/target/release/smp-server /usr/local/bin/smp-server
COPY --from=build /src/target/release/ntf-server /usr/local/bin/ntf-server
USER smprs
VOLUME ["/data"]
EXPOSE 5223 5229 9090/tcp
# Default: SMP relay with encrypted store on the /data volume.
# Mount a store key via SMP_STORE_KEY_FILE=/run/secrets/store_key (see docs/DEPLOYMENT.md).
ENTRYPOINT ["/usr/local/bin/smp-server"]
CMD ["--bind", "0.0.0.0:5223", "--tls", "localhost", "--store", "/data/store.dat", "--store-key-file", "/run/secrets/store_key", "--metrics", "127.0.0.1:9090"]
