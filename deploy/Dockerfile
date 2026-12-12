FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p ac-relay
FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/ac-relay /ac-relay
ENV AC_BIND=0.0.0.0:8787
EXPOSE 8787
ENTRYPOINT ["/ac-relay"]
