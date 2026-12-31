# syntax=docker/dockerfile:1
# Image of the /v1/scan facade over LlamaFirewall (https://github.com/meta-llama/PurpleLlama, MIT License).
# The upstream source is vendored under src/LlamaFirewall/, so the build needs nothing else from the PurpleLlama
# repository.
FROM python:3.12-slim-bookworm

ARG TORCH_DEVICE=cpu
ARG TORCH_INDEX_URL
ARG PIP_INDEX_URL=https://pypi.org/simple
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SEMGREP_SEND_METRICS=off

RUN set -eu; \
    case "$TORCH_DEVICE" in \
        cpu) torch_index=https://download.pytorch.org/whl/cpu ;; \
        cuda) torch_index=https://download.pytorch.org/whl/cu121 ;; \
        *) echo "TORCH_DEVICE must be cpu or cuda" >&2; exit 2 ;; \
    esac; \
    python -m pip install --no-cache-dir --index-url "${TORCH_INDEX_URL:-$torch_index}" 'torch==2.5.1'

WORKDIR /app
COPY src/LlamaFirewall/pyproject.toml src/LlamaFirewall/README.md src/LlamaFirewall/LICENSE ./
COPY src/LlamaFirewall/src ./src
COPY src/LlamaFirewall/api/requirements.txt ./api/
RUN cd api && python -m pip install --no-cache-dir -r requirements.txt 'codeshield==1.0.1'

# Preserve the Java rule fix already applied in the host deployment.
RUN python - <<'PY'
from importlib.metadata import distribution

path = distribution("codeshield").locate_file(
    "codeshield/insecure_code_detector/rules/semgrep/_generated_/java_codeshield.json"
)
rules = path.read_text(encoding="utf-8")
for target in ("*", "URL", "URI"):
    original = f'"pattern-inside": "import java.net.{target}\\n'
    fixed = f'"pattern-inside": "import java.net.{target};\\n'
    if original not in rules and fixed not in rules:
        raise ValueError(f"Unexpected CodeShield Java import rule for {target}")
    rules = rules.replace(original, fixed)
path.write_text(rules, encoding="utf-8")
PY

COPY src/LlamaFirewall/api/app.py ./api/
# CodeShield creates its Semgrep symlink on first import.
RUN python -c 'import codeshield.insecure_code_detector.oss' \
    && useradd --create-home --uid 10001 firewall
USER firewall
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "8000"]
