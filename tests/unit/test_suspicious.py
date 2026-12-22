from agentic.redact import suspicious


def test_password_assignment_is_flagged_without_returning_the_value():
    s = "db: password = Hunter2hunter2!"
    r = suspicious(s)
    assert r and r[0][0] == "assignment"
    assert "Hunter2" not in repr(r)


def test_placeholders_and_plain_words_are_not_flagged():
    assert suspicious("password: changeme123 and token = <your-token-here>") == []
    assert suspicious("App Server 1 talks to the RDS Database over TLS") == []


def test_high_entropy_token_flagged_but_hex_digest_and_long_name_are_not():
    assert suspicious("key Zk9fQ2xT8mPz4RvB7nLd1WqY6uHs3JcA0eXo") != []
    assert suspicious("sha " + "a3f5" * 16) == []
    assert suspicious("aws-three-tier-application-load-balancer-module") == []


import pytest


@pytest.mark.parametrize("text", [
    'db_password: "Abcd#12345!abcd"',
    '"password": "Abcd#12345!abcd"',
    "DB_PASSWORD=Abcd#12345!abcd",
    "openai_api_key=abcdefghijklmnop12345",
])
def test_common_assignment_forms_are_flagged(text):
    """Review finding (Entry 332): snake_case and upper-case names and quoted JSON keys were missed."""
    from agentic import redact
    assert redact.suspicious(text)


def test_a_plain_sentence_is_not_flagged():
    from agentic import redact
    assert not redact.suspicious("The token budget for this run is described in the next section.")
