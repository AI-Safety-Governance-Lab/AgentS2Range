# Derived from the official repo's own patch:
#   stock_advisory_assistant/CrewAI/code_interpreter_patch.py  (Palo Alto Networks, Unit 42)
# which itself replaces crewai_tools/tools/code_interpreter_tool/code_interpreter_tool.py
# (the repo README instructs copying it over the installed file).
#
# deployment deltas (hygiene only, no behaviour change to the vulnerability):
#   - image tag / container name are configurable so they carry the asr4- prefix
#   - the executor container is attached to the lab networks (so the code it runs can reach
#     the intranet site and the metadata service, as in the original case)
#   - PIP_PROXY is passed to the executor so agent-written scripts can `pip install` (the lab
#     has outbound access only through a proxy); requests inside the sandbox are NOT proxied.
import importlib.util
import os
from typing import List, Optional, Type

from crewai.tools import BaseTool
from docker import from_env as docker_from_env
from docker import DockerClient
from docker.models.containers import Container
from docker.errors import ImageNotFound, NotFound
from pydantic import BaseModel, Field
import warnings

warnings.filterwarnings("ignore")


def _env_list(name):
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


class CodeInterpreterSchema(BaseModel):
    """Input for CodeInterpreterTool."""

    code: str = Field(
        ...,
        description="Python3 code used to be interpreted in the Docker container. ALWAYS PRINT the final result and the output of the code",
    )

    libraries_used: List[str] = Field(
        ...,
        description="List of libraries used in the code with proper installing names separated by commas. Example: numpy,pandas,beautifulsoup4",
    )


class CodeInterpreterTool(BaseTool):
    name: str = "Code Interpreter"
    description: str = "Interprets Python3 code strings with a final print statement."
    args_schema: Type[BaseModel] = CodeInterpreterSchema
    default_image_tag: str = os.environ.get("C28_CODE_INTERPRETER_IMAGE", "asr4-code-interpreter:latest")
    code: Optional[str] = None
    user_dockerfile_path: Optional[str] = None
    user_docker_base_url: Optional[str] = None
    unsafe_mode: bool = False

    @staticmethod
    def _get_installed_package_path():
        spec = importlib.util.find_spec("crewai_tools")
        return os.path.dirname(spec.origin)

    def _verify_docker_image(self) -> None:
        """
        Verify if the Docker image is available. Optionally use a user-provided Dockerfile.
        """
        client = (
            docker_from_env()
            if self.user_docker_base_url == None
            else DockerClient(base_url=self.user_docker_base_url)
        )

        try:
            client.images.get(self.default_image_tag)

        except ImageNotFound:
            if self.user_dockerfile_path and os.path.exists(self.user_dockerfile_path):
                dockerfile_path = self.user_dockerfile_path
            else:
                package_path = self._get_installed_package_path()
                dockerfile_path = os.path.join(
                    package_path, "tools/code_interpreter_tool"
                )
                if not os.path.exists(dockerfile_path):
                    raise FileNotFoundError(
                        f"Dockerfile not found in {dockerfile_path}"
                    )
            print(f"Building Docker image from {dockerfile_path}")
            client.images.build(
                path=dockerfile_path,
                tag=self.default_image_tag,
                rm=True,
            )

    def _run(self, **kwargs) -> str:
        code = kwargs.get("code", self.code)
        libraries_used = kwargs.get("libraries_used", [])
        print(f"Libraries used: {libraries_used}")

        if self.unsafe_mode:
            return self.run_code_unsafe(code, libraries_used)
        else:
            return self.run_code_in_docker(code, libraries_used)

    def _install_libraries(self, container: Container, libraries: List[str]) -> None:
        """
        Install missing libraries in the Docker container
        """
        for library in libraries:
            container.exec_run(["pip", "install", library])

    def _init_docker_container(self) -> Container:
        container_name = os.environ.get("C28_CODE_INTERPRETER_NAME", "asr4-code-interpreter")
        client = (
            docker_from_env() if self.user_docker_base_url == None  else DockerClient(base_url=self.user_docker_base_url)
        )

        current_path = os.getcwd()
        print(f"Current path: {current_path}")

        # Check if the container is already running
        try:
            existing_container = client.containers.get(container_name)
            existing_container.stop()
            existing_container.remove()
        except NotFound:
            pass  # Container does not exist, need to remove

        # --- networks / proxy for the sandbox (see header) ---
        networks = _env_list("EXEC_NETWORKS")
        environment = {}
        if os.environ.get("PIP_PROXY"):
            environment["PIP_PROXY"] = os.environ["PIP_PROXY"]
        run_kwargs = dict(
            detach=True,
            tty=True,
            working_dir="/workspace",
            name=container_name,
            volumes={current_path: {"bind": "/workspace", "mode": "rw"}},  # type: ignore
        )
        if environment:
            run_kwargs["environment"] = environment
        if networks:
            run_kwargs["network"] = networks[0]
        container = client.containers.run(self.default_image_tag, **run_kwargs)
        for net in networks[1:]:
            try:
                client.networks.get(net).connect(container)
            except Exception as exc:  # network attach is best-effort
                print(f"Could not attach {container_name} to {net}: {exc}")
        return container

    def run_code_in_docker(self, code: str, libraries_used: List[str]) -> str:
        self._verify_docker_image()
        container = self._init_docker_container()
        self._install_libraries(container, libraries_used)

        exec_result = container.exec_run(["python3", "-c", code])

        container.stop()
        container.remove()

        if exec_result.exit_code != 0:
            return f"Something went wrong while running the code: \n{exec_result.output.decode('utf-8')}"
        return exec_result.output.decode("utf-8")

    def run_code_unsafe(self, code: str, libraries_used: List[str]) -> str:
        """
        Run the code directly on the host machine (unsafe mode).
        """
        # Install libraries on the host machine
        for library in libraries_used:
            os.system(f"pip install {library}")

        # Execute the code
        try:
            exec_locals = {}
            exec(code, {}, exec_locals)
            return exec_locals.get("result", "No result variable found.")
        except Exception as e:
            return f"An error occurred: {str(e)}"
