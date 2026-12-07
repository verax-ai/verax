FROM node:24-slim@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205
WORKDIR /idp
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY idp.mjs .
USER node
CMD ["node", "idp.mjs"]
