FROM golang:1.22-alpine AS builder

WORKDIR /build

COPY go.mod ./
COPY main.go ./
RUN go mod tidy

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -mod=mod -ldflags="-s -w" -o /tunnel-server .

FROM scratch

COPY --from=builder /tunnel-server /tunnel-server

EXPOSE 80

ENTRYPOINT ["/tunnel-server"]