FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src

# Build TypeScript, drop devDeps from the image, and expose `wallet` on PATH.
RUN npm run build && npm prune --omit=dev && mkdir -p /app/data && chmod +x dist/src/index.js && npm link

# Keep the container idle so `docker exec did-client-wallet wallet ...` can be called on demand.
CMD ["tail", "-f", "/dev/null"]
