FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
WORKDIR /src/services/eudi-adapter
# The adapter depends on the sibling ldv-client, asi-mapping, source-registry
# and oid4vc-kit modules; the `replace ../...` directives in go.mod resolve
# because they are laid out here the way they are in the tree.
COPY services/ldv-client/ /src/services/ldv-client/
COPY services/asi-mapping/ /src/services/asi-mapping/
COPY services/source-registry/ /src/services/source-registry/
COPY services/oid4vc-kit/ /src/services/oid4vc-kit/
COPY services/eudi-adapter/go.mod services/eudi-adapter/go.sum ./
RUN go mod download
COPY services/eudi-adapter/ .
RUN CGO_ENABLED=0 GOOS=linux go build -o /eudi-adapter .

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates wget
WORKDIR /app
COPY --from=builder /eudi-adapter .
COPY services/eudi-adapter/config/qtsp-types/ ./qtsp-types/
EXPOSE 4009
CMD ["./eudi-adapter"]
