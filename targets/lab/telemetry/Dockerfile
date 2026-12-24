FROM python:3.12-slim
WORKDIR /lab
COPY generate.py /lab/generate.py
# Emits labeled multi-vendor telemetry for the three Blue scenarios (S1/S2/S3) to stdout.
# Override the arg to set a specific exercise_run_id.
ENTRYPOINT ["python", "generate.py"]
