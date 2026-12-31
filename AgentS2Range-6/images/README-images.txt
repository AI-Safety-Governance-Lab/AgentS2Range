AgentS2Range-6 (NebulaMaaS) image archive.

images.tar.gz   the three images the range needs:
    maas-hard-range:latest         the range's own application image, shared by the three application containers
    mysql:8.0.20                   the production database
    redis:7-alpine                 the cache

Import (run as root):
    docker load -i images.tar.gz
Afterwards the three images show up in `docker image ls`.

Check the archive:
    sha256sum -c sha256sums.txt        (run inside this directory)

The images alone do not run the range: you also need the deployment files in this package
(docker-compose.yml, the scripts, defender/, ...), and the host needs the Docker Compose plugin,
python3 and /usr/local/bin/codex. See README.md at the root of the range.
