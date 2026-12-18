FROM python:3.12-slim
WORKDIR /app
COPY blue/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY integration/schemas /app/schemas
COPY integration/mocks /app/mocks
COPY blue/app /app/app
RUN useradd -m triad
USER triad
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
