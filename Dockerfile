FROM cgr.dev/chainguard/melange:latest AS melange

FROM golang:1.25.1-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY *.go ./
RUN CGO_ENABLED=0 go test -tags=nobadger,nomysql,nopgx ./...
RUN CGO_ENABLED=0 go build -tags=nobadger,nomysql,nopgx -trimpath -ldflags="-s -w" -o /apk-repo .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /apk-repo /usr/local/bin/apk-repo
COPY --from=melange /usr/bin/melange /usr/bin/melange
COPY keys/melange.rsa.pub /usr/share/apk-repo/melange.rsa.pub
ENV DATA_DIR=/data \
    BUNDLED_KEY=/usr/share/apk-repo/melange.rsa.pub \
    SIGNING_KEY=/secrets/melange.rsa \
    MELANGE_BIN=/usr/bin/melange \
    PORT=8080 \
    AUTO_HTTPS=off
VOLUME ["/data"]
EXPOSE 8080 80 443
CMD ["/usr/local/bin/apk-repo"]
