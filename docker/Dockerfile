FROM rust:1-alpine AS build
RUN apk add --no-cache build-base cmake perl clang-dev linux-headers
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p lanshare-cli \
 && install -D target/release/lanshare /out/lanshare

FROM alpine:3
RUN apk add --no-cache tailscale ca-certificates \
 && adduser -D -H -u 10001 lanshare \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/tailscale
VOLUME ["/var/lib/tailscale", "/tmp"]
COPY --from=build /out/lanshare /usr/local/bin/lanshare
COPY docker/entrypoint.sh /entrypoint.sh
USER 10001
EXPOSE 443
ENTRYPOINT ["/entrypoint.sh"]
