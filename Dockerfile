# Use official lightweight Python runtime
FROM python:3.11-slim

WORKDIR /app

# Prevent Python from writing pyc files and buffering stdout/stderr
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8000

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application codebase
COPY . .

# Install warden package
RUN pip install --no-cache-dir -e .

EXPOSE 8000

# Start Uvicorn bound to dynamic $PORT (required by Render, Railway, Fly.io, Cloud Run)
CMD ["sh", "-c", "uvicorn warden.main:app --host 0.0.0.0 --port ${PORT}"]
