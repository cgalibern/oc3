FROM golang:1.27 AS builder

ARG BUILDTIME
ARG VERSION

WORKDIR /opt/oc3
COPY . .

RUN echo "VERSION=${VERSION}"

RUN echo "BUILDTIME=${BUILDTIME}"

RUN echo "${VERSION}" > util/version/text/VERSION

RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o dist/oc3 .

# oc3-bmc, the optional poller of the BMC (bmc/README.md): shipped in the image
# so that a collector service runs it as one more container, its entrypoint
# set to /usr/bin/oc3-bmc. bmc/Dockerfile builds it apart for a remote site.
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.buildVersion=${VERSION}" -o dist/oc3-bmc ./bmc/cmd/oc3-bmc

# compobj, the compliance objects engine, one static binary a platform the
# om3 agents run on: the collector adds the one of an agent to the archive of
# the compliance modules it downloads (server.compliance_modules.compobj_dir).
RUN for p in linux/amd64 linux/arm64; do \
      CGO_ENABLED=0 GOOS=${p%/*} GOARCH=${p#*/} go build -trimpath -ldflags="-s -w" \
        -o dist/compobj/compobj.${p%/*}-${p#*/} ./compobj/cmd/compobj || exit 1; \
    done

RUN dist/oc3 version

RUN echo "Cache busted at $(date): oc3 version: $(./dist/oc3 version)"

# The form runner, oc3 form-runner, with the runtimes of the form scripts:
# docker build --target form-runner. Run it with an init (--init), the
# capabilities it needs only and none of the volumes or secrets of the
# collector, Redis its only link to it (cmd/form_runner.go).
FROM alpine:3.22.4 AS form-runner
ARG BUILDTIME
# iptables: the firewall rule leaving the scripts only the egress proxy
RUN apk add --no-cache bash ca-certificates curl iptables ip6tables jq python3
COPY --from=builder /opt/oc3/dist/oc3 /usr/bin/oc3
ENTRYPOINT ["/usr/bin/oc3"]
CMD ["form-runner"]
LABEL \
    org.opencontainers.image.authors="OpenSVC SAS" \
    org.opencontainers.image.created="${BUILDTIME}" \
    org.opencontainers.image.licenses="Apache-2.0" \
    org.opencontainers.image.url="https://github.com/opensvc/oc3"

FROM alpine:3.22.4
ARG BUILDTIME

# git keeps the history of the form definitions (forms revisions) and of
# the sysreports. oc3 is the PID 1 of the container and runs its git commands
# with their automatic gc in the foreground (util/git/command.go), which leaves
# no process behind. The form scripts run in the form runner, never here.
RUN apk add --no-cache bash git

COPY --from=builder /opt/oc3/dist/oc3 /usr/bin/oc3
COPY --from=builder /opt/oc3/dist/oc3-bmc /usr/bin/oc3-bmc
COPY --from=builder /opt/oc3/dist/compobj /usr/share/oc3/compobj

ENTRYPOINT ["/usr/bin/oc3"]
CMD ["worker"]

LABEL \
    org.opencontainers.image.authors="OpenSVC SAS" \
    org.opencontainers.image.created="${BUILDTIME}" \
    org.opencontainers.image.licenses="Apache-2.0" \
    org.opencontainers.image.url="https://github.com/opensvc/oc3"
