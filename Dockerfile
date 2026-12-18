FROM rust:1-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 darkey && mkdir /data && chown darkey /data
COPY --from=build /src/target/release/darkey-api /usr/local/bin/darkey-api
USER darkey
ENV DARKEY_ADDR=0.0.0.0:7700 DARKEY_DATA_DIR=/data
VOLUME /data
EXPOSE 7700
ENTRYPOINT ["darkey-api"]
