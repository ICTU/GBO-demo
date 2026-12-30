FROM golang:1.27-alpine@sha256:b8c9b82affbbb82a020bbcf998dad2ba9516944ac7e883524642a481a9505e9c AS builder
WORKDIR /src/services/business-wallet-demo
# Depends on the sibling oid4vc-kit module through `replace ../...` in
# go.mod. Build context: the repository root.
COPY services/oid4vc-kit/ /src/services/oid4vc-kit/
COPY services/business-wallet-demo/go.mod services/business-wallet-demo/go.sum ./
RUN go mod download
COPY services/business-wallet-demo/ .
RUN CGO_ENABLED=0 GOOS=linux go build -o /business-wallet-demo .

# walt.id's wallet, with the page next to it (start.sh).
FROM waltid/wallet-api2:1.3.3@sha256:9217ef72a68a03d47220da8aca64f7306fad24b5df8c99b1fe3592f23305f879
COPY --from=builder /business-wallet-demo /usr/local/bin/
COPY services/business-wallet-demo/start.sh /usr/local/bin/
RUN chown -R 1000 /waltid-wallet-api2/config
USER 1000
EXPOSE 8080
ENTRYPOINT ["start.sh"]
