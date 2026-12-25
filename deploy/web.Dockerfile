FROM node:24-alpine AS build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web .
RUN npm run build

FROM caddy:2-alpine
COPY --chmod=644 deploy/Caddyfile /etc/caddy/Caddyfile
COPY --chmod=755 --from=build /web/dist /srv
