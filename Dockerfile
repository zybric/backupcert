# Stage 1: Build TypeScript CLI
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --ignore-scripts

COPY src ./src
RUN npm run build

# Stage 2: Minimal runtime with Node 22 Alpine + Docker CLI
FROM node:22-alpine AS runtime
RUN apk add --no-cache docker-cli

WORKDIR /app
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/dist ./dist
COPY LICENSE README.md ./

RUN ln -s /app/dist/cli.js /usr/local/bin/backupcert && chmod +x /app/dist/cli.js

ENTRYPOINT ["backupcert"]
CMD ["--help"]
