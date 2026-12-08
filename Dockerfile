FROM python:3.11-slim

WORKDIR /app

COPY src/ /app/src/
COPY tests/ /app/tests/
COPY configs/ /app/configs/
COPY fixtures/ /app/fixtures/
COPY docs/ /app/docs/
COPY README.md pyproject.toml requirements.txt /app/

ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    APP_DATA_DIR=/tmp/ddl_guard_stream_data

EXPOSE 8000

CMD ["python3", "-m", "ddl_guard_stream.cli", "serve", "--host", "0.0.0.0", "--port", "8000"]
