FROM python:3.11-slim

RUN groupadd -r app && useradd -r -g app app
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Train the model at build time so the image is self-contained and starts serving
# immediately. The dataset is downloaded from public feeds (OpenPhish, Phishing.Database,
# Umbrella, Tranco) and the model is trained in a single step (~10 min).
#
# Production alternative: store trained models in a model registry (e.g. MLflow, S3) or
# mount them as a volume. A separate training job writes model.joblib to the registry,
# and the serving container pulls it at startup. This avoids re-downloading feeds and
# retraining on every image build.
RUN cd training && python build_dataset.py && python train_v2.py --version v2_1

# Fail the build if the model wasn't produced
RUN test -f training/models/v2_1/model.joblib

RUN chown -R app:app /app
USER app
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8001/health')" || exit 1
ENTRYPOINT ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8001"]
