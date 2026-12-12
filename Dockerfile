# Multi-stage production Dockerfile for TrustVault: Controlled File Sharing (Single-Origin API + SPA)
FROM node:22-alpine AS base
WORKDIR /app

# Install backend dependencies & build
FROM base AS backend-build
COPY backend/package*.json backend/
RUN npm --prefix backend ci
COPY backend/ backend/
RUN npm --prefix backend run prisma:generate && npm --prefix backend run build

# Install frontend dependencies & build
FROM base AS frontend-build
COPY frontend/package*.json frontend/
RUN npm --prefix frontend ci
COPY frontend/ frontend/
RUN npm --prefix frontend run build

# Production runtime image
FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV SERVE_FRONTEND=true

COPY backend/package*.json backend/
RUN npm --prefix backend ci --omit=dev && npm cache clean --force

COPY --from=backend-build /app/backend/node_modules/.prisma backend/node_modules/.prisma
COPY --from=backend-build /app/backend/dist backend/dist
COPY backend/prisma backend/prisma
COPY --from=frontend-build /app/frontend/dist frontend/dist

RUN chown -R node:node /app
USER node

EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4000/api/health || exit 1

WORKDIR /app/backend
CMD ["node", "dist/server.js"]
