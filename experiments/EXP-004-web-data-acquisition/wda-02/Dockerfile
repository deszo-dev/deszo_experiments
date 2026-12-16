FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
LABEL io.deszo.project="EXP-004-WDA-02" io.deszo.retention="cache"
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp/wda OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
    LITELLM_LOCAL_MODEL_COST_MAP=True HF_HUB_OFFLINE=1
COPY requirements.lock /opt/requirements.lock
RUN --mount=type=cache,id=wda02-pip,target=/root/.cache/pip \
    pip install --disable-pip-version-check --only-binary=:all: --timeout 100 uv==0.11.14
RUN --mount=type=cache,id=wda02-uv,target=/root/.cache/uv \
    UV_HTTP_TIMEOUT=120 uv pip install --system --only-binary :all: -r /opt/requirements.lock && uv pip check --system
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && apt-get install -y --no-install-recommends libatomic1 && \
    python -m playwright install-deps chromium && rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,source=.local/chrome.zip,target=/tmp/chrome.zip \
    echo '0809928b7d89fff5fbb0f135afd93b950be8d4260631eda83f9ab7bda23e5e2b  /tmp/chrome.zip' | sha256sum -c - && \
    python -m zipfile -e /tmp/chrome.zip /opt/browsers/chromium_headless_shell-1259 && \
    chmod 755 /opt/browsers/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell
USER 10001:10001
WORKDIR /lab/wda-02
CMD ["python", "-B", "run.py"]
