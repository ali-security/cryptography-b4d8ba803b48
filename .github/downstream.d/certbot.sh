#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/certbot/certbot
        git -C certbot checkout -q 8556a9c427670d91155b7dcd608af132a1b205f0  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd certbot
        git rev-parse HEAD
        uv pip install pip
        tools/pip_install.py -e ./acme[test]
        tools/pip_install.py -e ./certbot[test]
        uv pip install -U pyopenssl
        ;;
    run)
        cd certbot
        # Ignore some warnings for now since they're now automatically promoted
        # to errors. We can probably remove this when acme gets split into
        # its own repo
        pytest -Wignore certbot
        pytest acme
        ;;
    *)
        exit 1
        ;;
esac
