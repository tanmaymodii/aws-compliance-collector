from aws_live import evaluator


def test_registry_contains_expected_checks():
    checks = evaluator.load_registry()
    check_ids = {check.control_id for check in checks}
    assert {
        "CFG-001",
        "S3-ENC-001",
        "S3-PUB-001",
        "KMS-ROT-001",
        "IAM-ROOT-001",
    } <= check_ids
