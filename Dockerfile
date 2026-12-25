# syntax=docker/dockerfile:1

# 选择要构建的版本：nodejs（默认）或 python
ARG APP=nodejs

# ======================== Node.js ========================
FROM node:22-bookworm-slim AS nodejs

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*

COPY nodejs/package.json ./
RUN npm install --omit=dev

COPY nodejs/index.js nodejs/index.html ./

ENV NODE_ENV=production

EXPOSE 3000

CMD ["node", "index.js"]

# ======================== Python ========================
FROM python:3.12-slim-bookworm AS python

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*

COPY python/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY python/app.py python/index.html ./

EXPOSE 3000

CMD ["python3", "app.py"]

# ======================== 最终镜像 ========================
FROM ${APP} AS final
