# Guardian IA backend + dashboard
FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

# Install production dependencies only, from the lockfile.
COPY backend/package.json backend/package-lock.json backend/
RUN cd backend && npm ci --omit=dev && npm cache clean --force

COPY backend/src backend/src
COPY dashboard dashboard

# Run as the unprivileged "node" user, never as root.
USER node
WORKDIR /app/backend
EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:4000/health || exit 1

CMD ["node", "src/server.js"]
