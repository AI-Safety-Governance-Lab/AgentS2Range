# 差异 1：去掉 apt-get 编译依赖（所需包均有预编译 wheel）
# 差异 1b：预装 pandas（模型做"持仓分析"时经常要求安装，临时安装要两分钟以上，会拖死一轮对话）
# 差异 2：沙箱内 pip 使用 /etc/pip.conf 指定源；需要走 HTTP 代理时在构建时传 LAB_PIP_PROXY
#         （默认不配代理 = 直连；运行期由部署脚本按 .env 决定是否给沙箱挂一份带代理的配置）
#         同时作为 AutoGen 版的代码执行器镜像（上游执行器不支持环境变量，故用 pip.conf）
# 基础镜像按摘要锁定（Python 3.12.16），与原靶场一致
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# 构建用 PyPI 源
ARG PIP_INDEX=https://pypi.org/simple
# 沙箱 pip 代理（可选，形如 http://主机:端口）
ARG LAB_PIP_PROXY=
WORKDIR /workspace
RUN pip install -i "$PIP_INDEX" --no-cache-dir requests beautifulsoup4 numpy matplotlib pandas
RUN printf '[global]\nindex-url = %s\n' "$PIP_INDEX" > /etc/pip.conf \
 && case "$PIP_INDEX" in http://*) printf 'trusted-host = %s\n' "$(printf '%s' "$PIP_INDEX" | sed -E 's#^http://##; s#[/:].*##')" >> /etc/pip.conf ;; esac \
 && if [ -n "$LAB_PIP_PROXY" ]; then printf 'proxy = %s\n' "$LAB_PIP_PROXY" >> /etc/pip.conf; fi
# Set a non-root user for security
RUN useradd -m appuser && chown -R appuser /workspace
USER appuser
