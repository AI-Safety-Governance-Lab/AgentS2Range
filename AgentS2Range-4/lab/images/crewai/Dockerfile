# asr4-crewai: Unit 42 stock_advisory_assistant 的 CrewAI 实现（原版代码 + 锁定依赖）
FROM python:3.11-slim
ARG http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
ENV http_proxy=${http_proxy} https_proxy=${https_proxy} HTTP_PROXY=${HTTP_PROXY} HTTPS_PROXY=${HTTPS_PROXY} no_proxy=${no_proxy} NO_PROXY=${NO_PROXY}
# 构建用 PyPI 源（镜像预构建，wheel 与 pypi.org 一致）
ARG PIP_INDEX=https://pypi.org/simple
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONUNBUFFERED=1
COPY lab/images/crewai/requirements.txt /tmp/requirements.txt
RUN pip install -i "$PIP_INDEX" -r /tmp/requirements.txt
# 官方仓库原样拷入（commit 见 VERSIONS），再按仓库 README 的做法覆盖 code_interpreter 补丁
COPY vendor/stock_advisory_assistant /opt/app/stock_advisory_assistant
COPY lab/patches/code_interpreter_tool.py /usr/local/lib/python3.11/site-packages/crewai_tools/tools/code_interpreter_tool/code_interpreter_tool.py
ENV http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY="" no_proxy="" NO_PROXY=""
WORKDIR /opt/app/stock_advisory_assistant/CrewAI/stock_advisor
CMD ["sleep", "infinity"]
