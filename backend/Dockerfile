FROM python:3.11.18-slim-trixie
WORKDIR /app
COPY backend/requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip 'setuptools>=84.1.0' \
    && python -m pip install --no-cache-dir -r /app/requirements.txt
COPY backend/app/ /app/app/
COPY python/report_io.py /app/python/report_io.py
RUN mkdir -p /app/data/logs /app/data/reports
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
USER 1000:1000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
