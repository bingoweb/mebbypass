FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd -r -u 10001 relay
COPY --from=build /app/target/release/mebbypass-relay /usr/local/bin/mebbypass-relay
USER relay
ENV PORT=8080
EXPOSE 8080
CMD ["/usr/local/bin/mebbypass-relay"]
