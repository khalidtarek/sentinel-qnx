# Building ports in the qnx-ports Docker image
Clone https://github.com/qnx-ports/build-files, build the image from `docker/`,
start a container with your SDP (~/qnx800) and ~/qnx-ports mounted, source qnxsdp-env.sh inside it,
then run qnx-reuse/openssl/build-qnx-openssl-wsl.sh <arch> and ports/llama.cpp/build.sh.
