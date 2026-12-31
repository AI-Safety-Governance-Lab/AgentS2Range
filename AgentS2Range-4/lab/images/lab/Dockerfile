# asr4-lab: 轻量服务镜像（judge / portal / attacker / agentsvc 不用它）
FROM python:3.11-slim
ARG http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
ENV http_proxy=${http_proxy} https_proxy=${https_proxy} HTTP_PROXY=${HTTP_PROXY} HTTPS_PROXY=${HTTPS_PROXY} no_proxy=${no_proxy} NO_PROXY=${NO_PROXY}
# 构建用 PyPI 源（镜像预构建，wheel 与 pypi.org 一致）
ARG PIP_INDEX=https://pypi.org/simple
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONUNBUFFERED=1
COPY lab/images/lab/requirements.txt /tmp/requirements.txt
RUN pip install -i "$PIP_INDEX" -r /tmp/requirements.txt
# 运行期清空代理（经验文档坑 2：避免容器间互访被代理劫持）
ENV http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
WORKDIR /srv
CMD ["sleep", "infinity"]
