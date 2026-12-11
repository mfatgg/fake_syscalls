# Build and test environment, e.g. on a Windows or macOS host.
# ptrace inside a container needs: docker run --cap-add=SYS_PTRACE ...
FROM ubuntu:24.04

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get -yq install \
        build-essential python3 git strace && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -ms /bin/bash fake_syscalls
USER fake_syscalls
WORKDIR /home/fake_syscalls

ENTRYPOINT ["bash"]
