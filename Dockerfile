# vaglio web service. Node.js 24 ships OpenSSL 3.5, which the post-quantum handshake test needs.
FROM node:24-slim
ENV NODE_ENV=production \
    PORT=8080 \
    VAGLIO_DATA_DIR=/app/data \
    VAGLIO_TRUST_PROXY=1
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY public ./public
RUN mkdir -p /app/data && chown -R node:node /app/data
USER node
EXPOSE 8080
CMD ["node", "bin/vaglio.js", "serve"]
