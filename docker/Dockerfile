FROM t348575/muslrust-chef:1.97.1-stable AS chef
USER root
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --target x86_64-unknown-linux-musl -p lanshare-cli --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-musl -p lanshare-cli

FROM alpine:3
RUN apk add --no-cache tailscale ca-certificates \
 && adduser -D -H -u 10001 lanshare \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/tailscale
VOLUME ["/var/lib/tailscale", "/tmp"]
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/lanshare /usr/local/bin/lanshare
COPY docker/entrypoint.sh /entrypoint.sh
USER 10001
EXPOSE 443
ENTRYPOINT ["/entrypoint.sh"]
