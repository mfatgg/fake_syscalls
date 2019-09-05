#!/bin/sh
winpty docker run -it -v //home//fake_syscalls://home//fake_syscalls --cap-add=SYS_PTRACE ubuntu-dev
