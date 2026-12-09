#!/bin/bash -ex

case "${1}" in
    install)
        # NOTE: placed in /tmp to avoid inscrutable pytest failures
        # with 'unrecognized arguments: --benchmark-disable'
        git clone --filter=blob:none https://github.com/sigstore/sigstore-python /tmp/sigstore-python
        git -C /tmp/sigstore-python checkout -q 0b73349fb48679a3d4cd7af004f82743c63b9840  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd /tmp/sigstore-python
        git rev-parse HEAD
        uv pip install pip
        pip install -e ".[test]"
        ;;
    run)
        cd /tmp/sigstore-python
        # seal: run a local Timestamp Authority (as sigstore-python's own CI does) so the
        # timestamp_authority tests run instead of skipping; v1.2.8 = latest release at 2025-09-01
        wget -q https://github.com/sigstore/timestamp-authority/releases/download/v1.2.8/timestamp-server-linux-amd64 -O /tmp/timestamp-server
        chmod +x /tmp/timestamp-server
        /tmp/timestamp-server serve --port 3000 --disable-ntp-monitoring &
        sleep 5
        export TEST_SIGSTORE_TIMESTAMP_AUTHORITY_URL="http://localhost:3000/api/v1/timestamp"
        # Run only the unit tests, and skip any that require network access.
        pytest test/unit --skip-online
        ;;
    *)
        exit 1
        ;;
esac
