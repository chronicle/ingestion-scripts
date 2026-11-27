# Stage 1: Build React Vite app
FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Stage 2: Serve SPA & hardened zero-dependency Node BFF proxy as non-root user
FROM node:20-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080

COPY --from=builder --chown=node:node /app/dist ./dist
COPY --chown=node:node gcp_bff_proxy.mjs server.mjs ./

USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
