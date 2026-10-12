# syntax=docker/dockerfile:1

FROM python:3.13-slim

WORKDIR /app

# Non-root user setup
RUN groupadd -r appuser && useradd -r -g appuser appuser

# Install dependencies
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code and frozen results (read-only)
COPY src/ ./src/
COPY phase_c_statistics/ ./phase_c_statistics/

# Install agent-a2d package
RUN pip install --no-cache-dir -e .

RUN chown -R appuser:appuser /app

# Switch to non-root user
USER appuser

# Cloud Run expects the application to listen on $PORT
ENV PORT=8080
EXPOSE $PORT

# Start production server
CMD ["sh", "-c", "uvicorn agent_a2d.prototype.api:app --host 0.0.0.0 --port $PORT --workers 2 --limit-max-requests 1000 --timeout-keep-alive 5"]
