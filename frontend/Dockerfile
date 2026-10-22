# Demo app — frontend image: Vite build served by Caddy, which also
# reverse-proxies /api to the backend container (see Caddyfile).
#
# Build context: frontend/

FROM docker.io/library/node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Empty = same-origin: the login buttons link to /api/auth/... on whatever host
# serves the page (Caddy proxies it) instead of the dev default of
# http://localhost:8000, which isn't reachable from a browser in this setup.
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build

FROM docker.io/library/caddy:2-alpine
COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/dist /srv

EXPOSE 80 443
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
