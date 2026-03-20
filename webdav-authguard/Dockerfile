FROM golang:1.23-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o authguard .

FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /app/authguard /app/authguard
COPY --from=builder /app/config.example.yml /app/config.example.yml

RUN mkdir -p /data

EXPOSE 8080

ENTRYPOINT ["/app/authguard"]
CMD ["--config", "/app/config.yml"]
