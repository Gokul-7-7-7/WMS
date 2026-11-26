# Use official Python runtime as a parent image
FROM python:3.9-slim

# Set working directory
WORKDIR /app

# Install system dependencies (if any)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy only requirements first for caching
COPY Backend/requirements.txt ./requirements.txt

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application code
COPY Backend ./Backend
COPY Frontend ./Frontend

# Expose port (adjust if your FastAPI runs on a different port)
EXPOSE 8000

# Command to run the FastAPI app (adjust path if needed)
CMD ["uvicorn", "Backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
