# A stand-in for AWS IAM Identity Center's device login and logout
# (main.go): komando's own e2e fake, built from source here. komando runs
# on the host and reaches it on 127.0.0.1 (compose.yml publishes the port).
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -o /sso-fake main.go

FROM alpine:3.22
COPY --from=build /sso-fake /usr/local/bin/sso-fake
EXPOSE 8080
CMD ["/usr/local/bin/sso-fake"]
