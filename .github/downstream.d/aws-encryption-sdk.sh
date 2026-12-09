#!/bin/bash -ex

case "${1}" in
    install)
        git clone --filter=blob:none https://github.com/awslabs/aws-encryption-sdk-python
        git -C aws-encryption-sdk-python checkout -q cbfab663e94c4ed1db5211886770e1aa403a7c67  # seal: pin to the last commit before the 45.0.7 release (2025-09-01); HEAD has moved on 15 months
        cd aws-encryption-sdk-python
        git rev-parse HEAD
        uv pip install -e .
        uv pip install -r test/upstream-requirements-py311.txt
        ;;
    run)
        cd aws-encryption-sdk-python
        pytest -m local test/ --ignore test/mpl/ --junitxml=/tmp/seal-aws-pass1.xml
        # seal: the suite has complementary "with MPL" / "without MPL" tests, so one run always
        # skips half of them; run it again with the [MPL] extra installed so both halves execute
        echo "seal: second pass with aws-cryptographic-material-providers installed (runs the 'with MPL' tests the first pass skipped; the 'without MPL' ones it skips here ran in the first pass)"
        uv pip install -e ".[MPL]"
        pytest -m local test/ --ignore test/mpl/ --junitxml=/tmp/seal-aws-pass2.xml
        # seal: repeat both passes' totals and skip reasons as the job's last output
        echo "seal: pass 1 (without MPL)"
        python "${GITHUB_WORKSPACE}/.github/bin/seal_skip_report.py" /tmp/seal-aws-pass1.xml
        echo "seal: pass 2 (with MPL)"
        python "${GITHUB_WORKSPACE}/.github/bin/seal_skip_report.py" /tmp/seal-aws-pass2.xml
        ;;
    *)
        exit 1
        ;;
esac
