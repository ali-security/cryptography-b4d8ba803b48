#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/secdev/scapy
        git -C scapy checkout -q 3363981813a8e968c20fa1d3641907daa83b37d6  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd scapy
        git rev-parse HEAD
        uv pip install tox
        ;;
    run)
        cd scapy
        TOX_OVERRIDE="testenv:cryptography.deps=file://$(realpath ..)" tox -e cryptography
        ;;
    *)
        exit 1
        ;;
esac
