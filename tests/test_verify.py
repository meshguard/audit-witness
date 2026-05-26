from audit_witness.verify import hash_pair, verify_inclusion


def test_verify_inclusion_single_sibling():
    left = "00" * 32
    right = "11" * 32
    root = hash_pair(left, right)

    assert verify_inclusion(right, [{"position": "left", "hash": left}], root)

