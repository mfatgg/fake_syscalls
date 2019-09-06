#!/bin/sh
winpty docker run -it -p 30022:30022 -v //home//fake_syscalls://home//fake_syscalls --cap-add=SYS_PTRACE ubuntu-dev
