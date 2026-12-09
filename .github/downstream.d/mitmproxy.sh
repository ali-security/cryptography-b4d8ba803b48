#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/mitmproxy/mitmproxy
        git -C mitmproxy checkout -q 38a7ee9867f9c472a7557c511bed487e18e96ebf  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd mitmproxy
        git rev-parse HEAD
        uv pip install -r <(env -u UV_INDEX_URL uv export --locked) -e .  # seal: export against the lockfile's own index (the time-machine UV_INDEX_URL makes uv think uv.lock is stale)
        ;;
    run)
        cd mitmproxy
        pytest test
        ;;
    *)
        exit 1
        ;;
esac
