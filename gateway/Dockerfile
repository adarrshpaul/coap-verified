# Build from the repository root: docker build -f gateway/Dockerfile -t coap-gateway .
FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make gcc g++ perl
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p coap-gateway --features vendored-openssl

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source=https://github.com/adarrshpaul/coap-verified \
      org.opencontainers.image.description="CoAP gateway with DTLS. It sends the requests of devices to an HTTP function." \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=build /src/target/release/coap-gateway /coap-gateway
# In a release, also the licences of the other projects: scripts/licences.py.
COPY LICENSE-* /usr/share/doc/coap-gateway/
EXPOSE 5684/udp 9090/tcp
ENTRYPOINT ["/coap-gateway"]
