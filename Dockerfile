FROM golang:1.24-alpine AS build
WORKDIR /app
COPY server.go .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o server server.go

FROM alpine:3.20
RUN apk add --no-cache curl
COPY --from=build /app/server /server
EXPOSE 8080
CMD ["/server"]
