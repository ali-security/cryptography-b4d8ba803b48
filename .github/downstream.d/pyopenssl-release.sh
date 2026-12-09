#!/bin/bash -ex

case "${1}" in
    install)
        VERSION=25.1.0  # seal: latest pyOpenSSL release as of the 45.0.7 release (2025-09-01); was: $(curl https://pypi.org/pypi/pyOpenSSL/json | jq -r .info.version)
        git clone https://github.com/pyca/pyopenssl
        cd pyopenssl
        git checkout "$VERSION"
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
