# The build stage.
FROM golang:1.27.4-alpine AS builder

ARG VERSION=DEV-SNAPSHOT
ARG COMMIT=N/A

# The user and group files of the final image. The process runs as nobody.
RUN mkdir /user && \
    echo 'nobody:x:65534:65534:nobody:/:' > /user/passwd && \
    echo 'nobody:x:65534:' > /user/group

# The CA certificates for the HTTPS calls.
RUN apk add --no-cache ca-certificates

WORKDIR /src

# The dependencies change less often than the code, so this layer stays in the cache.
COPY ./go.mod ./go.sum ./
RUN go mod download

COPY ./ ./

# A static executable. .dockerignore removes .git, so Go adds no VCS information.
RUN CGO_ENABLED=0 go build -ldflags \
    "-s -w -X github.com/evenh/intercert/cmd.Version=${VERSION} -X github.com/evenh/intercert/cmd.Commit=${COMMIT}" \
    -o /intercert .

# The final image.
FROM scratch AS final

COPY --from=builder /user/group /user/passwd /etc/
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /intercert /intercert

# The gRPC port and the HTTP port of the server. The process is not root, so the ports are
# above 1024.
EXPOSE 6300 6301

USER nobody:nobody

ENTRYPOINT ["/intercert"]
