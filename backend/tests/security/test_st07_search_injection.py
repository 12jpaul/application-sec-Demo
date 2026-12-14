"""
ST-07 – SQL injection in search / filter parameters.

Threat : T7 (SQL injection in search endpoint)
Control: ORM-only lookups (Q objects); ListingSearchParamsSerializer validates
         and length-caps all query parameters before they reach the ORM;
         no raw SQL is used anywhere in the listings module.

Pass when:
  - SQL injection strings in ?q=, ?category=, ?min_price= return 200/400/empty
    results without raising a database error or leaking stack traces.
  - Query longer than MAX_QUERY_LENGTH (200) returns 400.
  - Invalid price values return 400.
  - All responses are generic; no DB error details leak (SR-12/T17).
"""

import pytest

from listings.models import Category

LISTINGS_URL = "/api/listings/"


@pytest.fixture
def category(db):
    return Category.objects.create(
        name="Electronics", slug="electronics", is_active=True
    )


@pytest.mark.django_db
def test_st07_sql_injection_in_q_returns_empty(api_client, category):
    """
    SQL injection in the keyword search ?q= parameter is treated as literal text.
    The ORM never builds raw SQL from user input (T7/SR-07).
    """
    payloads = [
        "' OR '1'='1",
        "'; DROP TABLE listings_listing; --",
        "1 UNION SELECT * FROM accounts_user --",
        "admin'--",
        '" OR ""="',
    ]
    for payload in payloads:
        res = api_client.get(LISTINGS_URL, {"q": payload})
        # Must be 200 (not 500 / DB error) with empty results (T7/SR-07)
        assert res.status_code == 200, f"Payload caused error: {payload!r}"
        assert res.data["count"] == 0, f"Injection leaked rows for: {payload!r}"


@pytest.mark.django_db
def test_st07_long_query_rejected(api_client):
    """
    Query longer than MAX_QUERY_LENGTH (200 chars) is rejected with 400 (T7/SR-07).
    Caps query length before it reaches the ORM to prevent ReDoS-style exhaustion.
    """
    long_q = "a" * 201
    res = api_client.get(LISTINGS_URL, {"q": long_q})
    assert res.status_code == 400  # T7/SR-07: length cap enforced


@pytest.mark.django_db
def test_st07_invalid_category_rejected(api_client):
    """Non-integer category ID returns 400 (serializer rejects invalid input T7/SR-07)."""
    res = api_client.get(LISTINGS_URL, {"category": "1' OR 1=1 --"})
    assert res.status_code == 400


@pytest.mark.django_db
def test_st07_invalid_price_rejected(api_client):
    """Non-numeric min_price / max_price returns 400 (T7/SR-07)."""
    res = api_client.get(LISTINGS_URL, {"min_price": "' OR 1=1"})
    assert res.status_code == 400

    res = api_client.get(LISTINGS_URL, {"max_price": "abc"})
    assert res.status_code == 400


@pytest.mark.django_db
def test_st07_negative_price_rejected(api_client):
    """Negative min_price / max_price returns 400 (validation T7/SR-07)."""
    res = api_client.get(LISTINGS_URL, {"min_price": "-1"})
    assert res.status_code == 400


@pytest.mark.django_db
def test_st07_district_injection_returns_empty(api_client, category):
    """SQL injection in ?district= is treated as text and returns empty results."""
    res = api_client.get(LISTINGS_URL, {"district": "Kigali' OR '1'='1"})
    assert res.status_code == 200
    assert res.data["count"] == 0
