FROM python:3.14-slim

ARG PHISHING_ML=0

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HOME=/app/data/hf-cache \
    PHANTOM_LOCAL_AGENT=0

WORKDIR /app

COPY requirements.txt requirements-phishing.txt ./
RUN pip install -r requirements.txt \
    && if [ "$PHISHING_ML" = "1" ]; then \
         pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-phishing.txt; \
       fi

RUN useradd --system --create-home --uid 10001 phantom

COPY app ./app
COPY samples ./samples
COPY phishing_ai_model ./phishing_ai_model
RUN mkdir -p data && chown -R phantom:phantom /app/data

USER phantom

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
