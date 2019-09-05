#!/bin/sh

rm -rf docker_build
mkdir docker_build
winpty docker build -t ubuntu-dev -f Dockerfile docker_build/
