# oc3-bmc alone, for a site apart from the collector (the collector image ships
# it too, as /usr/bin/oc3-bmc): build from the root of the repository
#   docker build -f bmc/Dockerfile -t oc3-bmc .
FROM golang:1.27 AS builder
ARG VERSION
WORKDIR /opt/oc3
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /oc3-bmc ./bmc/cmd/oc3-bmc

FROM alpine:3.22.4
RUN apk add --no-cache ca-certificates
COPY --from=builder /oc3-bmc /usr/local/bin/oc3-bmc
USER 65534:65534
ENTRYPOINT ["oc3-bmc"]
CMD ["poll", "-config", "/etc/oc3-bmc/poller.yaml"]
