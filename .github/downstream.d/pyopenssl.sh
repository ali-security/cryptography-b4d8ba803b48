#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/pyca/pyopenssl
        git -C pyopenssl checkout -q 56199439d5c0b7c462b6c4f190855099f7296417  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd pyopenssl
        git rev-parse HEAD
        uv pip install -e ".[test]"
        ;;
    run)
        cd pyopenssl
        pytest tests
        ;;
    *)
        exit 1
        ;;
esac
