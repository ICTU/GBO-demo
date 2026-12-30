FROM golang:1.27-alpine@sha256:b8c9b82affbbb82a020bbcf998dad2ba9516944ac7e883524642a481a9505e9c AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /qerds-demo .

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
WORKDIR /app
COPY --from=builder /qerds-demo .
# A new volume on /data gets this owner.
RUN mkdir /data && chown 1000 /data
USER 1000
EXPOSE 8080
CMD ["./qerds-demo"]
