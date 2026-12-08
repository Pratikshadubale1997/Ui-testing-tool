FROM node:24-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    UI_AGENT_HOSTED=1 \
    UI_AGENT_CHROMIUM_EXECUTABLE=/usr/bin/chromium

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

COPY server.js hosted-browser.js ux-analysis.js ui-testing-agent.html ./

USER node
CMD ["node", "server.js"]
