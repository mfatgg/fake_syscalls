FROM ubuntu:18.04

ENV TERM xterm-256color

# Select simple stable german debian mirror
RUN echo deb http://de.archive.ubuntu.com/ubuntu/ bionic main universe > /etc/apt/sources.list && \
    echo deb http://de.archive.ubuntu.com/ubuntu/ bionic-security main universe >> /etc/apt/sources.list && \
    echo deb http://de.archive.ubuntu.com/ubuntu/ bionic-updates main universe >> /etc/apt/sources.list

# Install needed ubuntu packages
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get -yq install \
        vim mc build-essential git-core autoconf automake \
        libcap-dev linux-headers-generic libunwind8-dev liblzma-dev \
        strace dropbear

RUN useradd -ms /bin/bash fake_syscalls
USER fake_syscalls
WORKDIR /home/fake_syscalls

ENTRYPOINT bash
