# 先构建零外链页面；前端依赖不进入运行镜像。
FROM node:24-bookworm-slim AS ui
WORKDIR /ui
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run typecheck && npm run build

FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /ui/dist/index.html web/dist/index.html
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /packetlab .

# 离线分析不需要抓包权限、特权容器或宿主网络。
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 packetlab
COPY --from=build /packetlab /usr/local/bin/packetlab
ENV PACKETLAB_CONTAINER=1
USER packetlab
WORKDIR /home/packetlab
EXPOSE 8787
ENTRYPOINT ["packetlab"]
CMD ["serve", "--no-browser", "--listen", "0.0.0.0:8787"]
