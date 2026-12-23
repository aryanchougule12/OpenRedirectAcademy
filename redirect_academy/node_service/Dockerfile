FROM node:22-alpine
WORKDIR /app
COPY redirect_academy/node_service/server.cjs ./server.cjs
ENV NODE_BIND=0.0.0.0 NODE_PORT=8185 NODE_ORIGIN=http://localhost:8185
EXPOSE 8185
CMD ["node", "server.cjs"]
