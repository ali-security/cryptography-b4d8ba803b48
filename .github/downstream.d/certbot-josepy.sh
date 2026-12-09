#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/certbot/josepy
        git -C josepy checkout -q f74100c800fd280f0640d320052a9680da56be95  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd josepy
        git rev-parse HEAD
        curl -sSL https://install.python-poetry.org | POETRY_VERSION=2.1.4 python3 -  # seal: installer defaults to the 2026 Poetry; 2.1.4 was current at the 45.0.7 release
        "${HOME}/.local/bin/poetry" self add poetry-plugin-export
        "${HOME}/.local/bin/poetry" export -f constraints.txt --dev --without-hashes -o constraints.txt
        uv pip install -e . pytest -c constraints.txt
        ;;
    run)
        cd josepy
        pytest tests
        ;;
    *)
        exit 1
        ;;
esac
