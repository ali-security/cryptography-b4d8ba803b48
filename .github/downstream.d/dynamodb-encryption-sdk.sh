#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/awslabs/aws-dynamodb-encryption-python
        git -C aws-dynamodb-encryption-python checkout -q a16e536573a89f53a2ad82e55aa8acb090a37ebe  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd aws-dynamodb-encryption-python
        git rev-parse HEAD
        uv pip install -e .
        uv pip install -r test/upstream-requirements-py311.txt
        ;;
    run)
        cd aws-dynamodb-encryption-python
        pytest -n auto test/ -m "local and not slow and not veryslow and not nope"
        ;;
    *)
        exit 1
        ;;
esac
