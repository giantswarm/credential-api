FROM --platform=$BUILDPLATFORM gsoci.azurecr.io/giantswarm/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ARG TARGETOS
ARG TARGETARCH
COPY credential-api-${TARGETOS}-${TARGETARCH} /credential-api
USER 65532:65532
ENTRYPOINT ["/credential-api"]
