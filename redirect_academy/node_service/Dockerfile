FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app
COPY redirect_academy/node_service/server.cjs ./server.cjs
ENV NODE_BIND=0.0.0.0 NODE_PORT=8185 NODE_ORIGIN=http://localhost:8185
EXPOSE 8185
CMD ["node", "server.cjs"]
