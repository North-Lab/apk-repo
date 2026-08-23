FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go test ./...
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /apk-repo .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /apk-repo /usr/local/bin/apk-repo
COPY keys/melange.rsa.pub /usr/share/apk-repo/melange.rsa.pub
ENV DATA_DIR=/data \
    BUNDLED_KEY=/usr/share/apk-repo/melange.rsa.pub \
    PORT=8080
VOLUME ["/data"]
EXPOSE 8080
CMD ["/usr/local/bin/apk-repo"]
