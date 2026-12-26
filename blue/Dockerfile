FROM python:3.12-slim
WORKDIR /app
COPY blue/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY integration/schemas /app/schemas
COPY integration/mocks /app/mocks
COPY blue/app /app/app
# Triage uses the shared language-model client, which lives in the Red package. Only that client and
# the planner's provider lookup are copied: no attack code goes into the Blue image.
COPY red/app/triad_red/__init__.py red/app/triad_red/llm.py red/app/triad_red/planner.py /app/shared/triad_red/
ENV PYTHONPATH=/app/shared
RUN useradd -m triad
USER triad
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
