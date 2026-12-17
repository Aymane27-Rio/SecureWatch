FROM python:3.11.18-slim-trixie

# Creating the app directory
WORKDIR /app

# installing requiements
COPY python/requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip 'setuptools>=84.1.0' \
    && python -m pip install --no-cache-dir -r requirements.txt

# Copy only the files required by the scanner and exporter.
COPY python/ ./python/
COPY frontend/src/coverage-rules.json ./python/coverage-rules.json
COPY scripts/ ./scripts/
COPY modules/ ./modules/
COPY config/ ./config/

# execution rights to scripts
RUN chmod +x scripts/*.sh modules/*.sh

# Default command: run full sweep
CMD ["bash", "scripts/securewatch.sh"]
