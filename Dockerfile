FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund --fetch-retries=1 --fetch-timeout=20000 && npm cache clean --force
COPY --chmod=0444 server.mjs ./
USER node
CMD ["node", "server.mjs"]
