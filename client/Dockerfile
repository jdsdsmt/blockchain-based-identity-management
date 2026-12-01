FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev

COPY src ./src
RUN mkdir -p /app/data && chmod +x src/index.js && npm link

CMD ["node", "src/index.js"]
