# Build from the repository root: docker build -f gateway/Dockerfile -t coap-gateway .
FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make gcc g++ perl
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p coap-gateway

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/coap-gateway /coap-gateway
EXPOSE 5683/udp
# The program stops on SIGINT.
STOPSIGNAL SIGINT
ENTRYPOINT ["/coap-gateway"]
