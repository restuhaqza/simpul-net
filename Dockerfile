# syntax=docker/dockerfile:1

# Build the React panel first. Its dist/ is copied into the Go build stage so
# go:embed can include the real assets instead of the committed placeholder.
FROM node:24-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27.3-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/simpul ./cmd/simpul

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/simpul /simpul
USER nonroot:nonroot
ENTRYPOINT ["/simpul"]
CMD ["serve", "--config", "/etc/simpul/serve.yaml"]
