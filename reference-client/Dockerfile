# V9 Reference Client：两阶段构建
#   1) node 编译 Client SDK（dist 不进 git，由构建期生成）
#   2) nginx 托管静态页面 + SDK + 同源反代 Gateway
FROM node:22-alpine AS sdk-builder
WORKDIR /build/packages/client-sdk
COPY packages/client-sdk/package.json packages/client-sdk/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY packages/client-sdk/tsconfig.json ./
COPY packages/client-sdk/src ./src
RUN npm run build

FROM nginx:1.27-alpine
COPY reference-client/nginx.conf /etc/nginx/conf.d/default.conf
COPY reference-client/index.html reference-client/style.css reference-client/main.js \
     /usr/share/nginx/html/
COPY --from=sdk-builder /build/packages/client-sdk/dist /usr/share/nginx/html/sdk
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1
