"""
ST-01 (Phase 3) – New seller listing limits.

Threat : T1 (Fake/spam seller accounts flood marketplace)
Control: First 3 listings auto-set PENDING_REVIEW; ListingCreateThrottle (5/day
         per authenticated user); is_seller flag set on first listing creation.

Pass when:
  - First listing is PENDING_REVIEW; 4th listing is ACTIVE.
  - 6th listing in one day returns 429 (throttle).
  - Non-owner receives 404 (not 403) when requesting another user's listing.
  - Unauthenticated user cannot create a listing (401).
  - Unverified user cannot create a listing (403 from IsPhoneVerified).
"""

import pytest

from listings.models import Category, Listing

LISTINGS_URL = "/api/listings/"
_PASSWORD = "Str0ng_Pass!1"


@pytest.fixture
def category(db):
    return Category.objects.create(
        name="Electronics", slug="electronics", is_active=True
    )


@pytest.fixture
def listing_data(category):
    return {
        "title": "Test Phone",
        "description": "A used smartphone",
        "price": "50000.00",
        "condition": "used",
        "category": category.pk,
        "district": "Kigali",
        "sector": "Nyarugenge",
    }


@pytest.mark.django_db
def test_st01_first_listing_is_pending_review(
    api_client, make_verified_user, tokens_for, listing_data
):
    """First listing created by any seller is PENDING_REVIEW (T1/SR-11)."""
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    assert res.status_code == 201
    assert res.data["status"] == Listing.Status.PENDING_REVIEW


@pytest.mark.django_db
def test_st01_fourth_listing_is_active(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    First 3 listings → PENDING_REVIEW; 4th listing → ACTIVE.
    Ensures the PENDING_REVIEW_THRESHOLD (3) logic is correct (T1/SR-11).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    for i in range(3):
        data = {**listing_data, "title": f"Item {i}"}
        res = api_client.post(LISTINGS_URL, data, format="json")
        assert res.status_code == 201
        assert res.data["status"] == Listing.Status.PENDING_REVIEW

    # 4th listing should be ACTIVE
    res = api_client.post(
        LISTINGS_URL, {**listing_data, "title": "Item 4"}, format="json"
    )
    assert res.status_code == 201
    assert res.data["status"] == Listing.Status.ACTIVE


@pytest.mark.django_db
def test_st01_sixth_listing_throttled(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    6th listing in one day returns 429 (ListingCreateThrottle: 5/day, T1/SR-11).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    for i in range(5):
        data = {**listing_data, "title": f"Allowed {i}"}
        res = api_client.post(LISTINGS_URL, data, format="json")
        assert res.status_code == 201, f"Request {i + 1} should succeed"

    # 6th must be throttled
    res = api_client.post(
        LISTINGS_URL, {**listing_data, "title": "Blocked"}, format="json"
    )
    assert res.status_code == 429  # T1/SR-11: daily limit enforced


@pytest.mark.django_db
def test_st01_non_owner_gets_404_not_403(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    Non-owner requesting another user's listing detail returns 404, not 403 (T3/SR-03).
    Prevents IDOR confirmation that the listing exists.
    """
    owner = make_verified_user()
    other = make_verified_user()

    # Create listing as owner
    access_owner, _ = tokens_for(owner)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_owner}")
    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    assert res.status_code == 201
    listing_id = res.data["id"]

    # Set listing to HIDDEN (simulating moderation or private status)
    Listing.objects.filter(pk=listing_id).update(status=Listing.Status.HIDDEN)

    # Non-owner should get 404 (not 403) on PATCH/DELETE (T3/SR-03)
    access_other, _ = tokens_for(other)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_other}")

    res = api_client.patch(
        f"{LISTINGS_URL}{listing_id}/", {"title": "Hacked"}, format="json"
    )
    assert res.status_code == 404  # T3: existence not confirmed

    res = api_client.delete(f"{LISTINGS_URL}{listing_id}/")
    assert res.status_code == 404  # T3: existence not confirmed


@pytest.mark.django_db
def test_st01_unauthenticated_cannot_create(api_client, listing_data):
    """Unauthenticated requests to POST /listings/ return 401 (default deny T8/SR-03)."""
    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    assert res.status_code == 401


@pytest.mark.django_db
def test_st01_unverified_user_cannot_create(api_client, listing_data):
    """
    A user whose phone is not verified cannot create listings (IsPhoneVerified T1/SR-01).
    Returns 403.
    """
    from accounts.models import User

    user = User.objects.create_user(
        phone="+250788991001",
        password=_PASSWORD,
        display_name="Unverified",
        is_active=True,
        is_phone_verified=False,
    )
    from rest_framework_simplejwt.tokens import RefreshToken

    access = str(RefreshToken.for_user(user).access_token)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    assert res.status_code == 403  # IsPhoneVerified blocks access (T1/SR-01)
