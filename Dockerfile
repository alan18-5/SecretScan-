FROM node:20-alpine AS web
WORKDIR /web
COPY frontend/package.json ./
RUN npm install
COPY frontend/ .
RUN npm run build

FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY secretscan ./secretscan
RUN pip install --no-cache-dir ".[api,postgres]"
COPY --from=web /web/dist ./frontend/dist
RUN useradd -m app && chown -R app /app
USER app
ENV SECRETSCAN_FRONTEND_DIR=/app/frontend/dist
EXPOSE 8000
CMD ["uvicorn", "secretscan.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
