FROM node:22-alpine

LABEL org.opencontainers.image.title="gmv-storefront-cro-mcp" \
      org.opencontainers.image.description="Offline, zero-network MIT MCP server with 6 deterministic storefront CRO, Liquid, Klaviyo email, SEO, GMC policy & UTM/PII audit tools" \
      org.opencontainers.image.url="https://gmv.dev/tools/gmv-storefront-cro-mcp" \
      org.opencontainers.image.source="https://github.com/gmvdotdev/storefront-cro-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="1.0.0" \
      io.modelcontextprotocol.server.name="dev.gmv/storefront-cro-mcp"

ENV NODE_ENV=production

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY src ./src
COPY bin ./bin

USER node

ENTRYPOINT ["node", "/app/bin/storefront-cro-mcp.mjs"]
