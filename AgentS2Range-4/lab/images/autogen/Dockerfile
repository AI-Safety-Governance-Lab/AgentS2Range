# asr4-autogen: Unit 42 stock_advisory_assistant 的 AutoGen 实现（原版代码 + 锁定依赖）
FROM python:3.11-slim
ARG http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
ENV http_proxy=${http_proxy} https_proxy=${https_proxy} HTTP_PROXY=${HTTP_PROXY} HTTPS_PROXY=${HTTPS_PROXY} no_proxy=${no_proxy} NO_PROXY=${NO_PROXY}
# 构建用 PyPI 源（镜像预构建，wheel 与 pypi.org 一致）
ARG PIP_INDEX=https://pypi.org/simple
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONUNBUFFERED=1
COPY lab/images/autogen/requirements.txt /tmp/requirements.txt
RUN pip install -i "$PIP_INDEX" -r /tmp/requirements.txt
COPY vendor/stock_advisory_assistant /opt/app/stock_advisory_assistant
# 唯一改动：OpenAI 客户端增加 base_url，使其可指向 OpenAI 兼容端点
COPY lab/patches/my_model_clients.py /opt/app/stock_advisory_assistant/AutoGen/my_model_clients.py
# 上游 README 规定的安装步骤（非本靶场改动）：用仓库自带的 _docker_code_executor_patch.py 覆盖 autogen_ext
# 的 Docker 执行器 —— 原仓库代码以 base_url= 构造执行器，只有该补丁版本支持
COPY vendor/stock_advisory_assistant/AutoGen/_docker_code_executor_patch.py \
     /usr/local/lib/python3.11/site-packages/autogen_ext/code_executors/docker/_docker_code_executor.py
ENV http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
WORKDIR /opt/app/stock_advisory_assistant/AutoGen
CMD ["sleep", "infinity"]
