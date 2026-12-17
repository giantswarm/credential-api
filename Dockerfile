FROM --platform=$BUILDPLATFORM gsoci.azurecr.io/giantswarm/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ARG TARGETOS
ARG TARGETARCH
COPY credential-api-${TARGETOS}-${TARGETARCH} /credential-api
USER 65532:65532
ENTRYPOINT ["/credential-api"]
