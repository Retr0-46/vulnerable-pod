FROM golang:1.27.5-alpine3.25 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /out/filebox . \
    && mkdir /out/data \
    && chown 65532:65532 /out/data \
    && chmod 0750 /out/data

FROM alpine:3.25
WORKDIR /app
COPY --from=build /out/ /app/

# net/http can spill multipart uploads to disk.
ENV TMPDIR=/app/data
VOLUME ["/app/data"]
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app/filebox"]
