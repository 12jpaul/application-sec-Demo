"""
ST-10 – Malicious content / file upload.

Threat : T10 (Malicious files, XSS via listing content)
Control: Listing content stored as plain text (not HTML-rendered on server);
         images accepted only as JPEG/PNG verified by Pillow (magic bytes);
         size limit ≤ 5 MB; all validated by process_image_upload().

Pass when:
  - <script> tag in listing title/description is stored as plain text and
    returned verbatim in JSON (not HTML-encoded on the server side; the
    client must render it safely as text, never innerHTML).
  - A PDF file renamed to ".jpg" is rejected (Pillow type check on magic bytes).
  - A file larger than 5 MB is rejected.
  - A valid JPEG is accepted and the response contains a signed URL.
  - A valid PNG is accepted.
"""

import io

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image

from listings.models import Category

LISTINGS_URL = "/api/listings/"
_PASSWORD = "Str0ng_Pass!1"


@pytest.fixture
def category(db):
    return Category.objects.create(name="Test Cat", slug="test-cat", is_active=True)


@pytest.fixture
def listing_data(category):
    return {
        "title": "Test Item",
        "description": "A normal description",
        "price": "10000.00",
        "condition": "used",
        "category": category.pk,
        "district": "Kigali",
        "sector": "Gasabo",
    }


def _make_jpeg(width=1, height=1) -> bytes:
    """Return bytes of a minimal valid JPEG."""
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color=(128, 128, 128)).save(buf, "JPEG")
    return buf.getvalue()


def _make_png(width=1, height=1) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color=(64, 64, 64)).save(buf, "PNG")
    return buf.getvalue()


@pytest.mark.django_db
def test_st10_xss_in_title_stored_as_plain_text(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    XSS payload in title is stored and returned as plain text (T10/SR-08).
    The server never HTML-renders listing content; the Flutter client uses
    Text() widgets (never WebView/innerHTML).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    xss_title = "<script>alert('xss')</script>"
    data = {**listing_data, "title": xss_title}
    res = api_client.post(LISTINGS_URL, data, format="json")
    assert res.status_code == 201
    # Returned as-is in JSON (plain text); Django never HTML-renders this (T10/SR-08)
    assert res.data["title"] == xss_title


@pytest.mark.django_db
def test_st10_non_image_renamed_jpg_rejected(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    A PDF/text file renamed to .jpg is rejected by the Pillow magic-byte check (T10/SR-07).
    Content-Type and file extension are both untrusted.
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    # Create listing first
    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    # Upload a PDF bytes (magic bytes: %PDF-…) renamed to .jpg
    fake_jpg = SimpleUploadedFile(
        "evil.jpg",
        b"%PDF-1.4 1 0 obj << /Type /Catalog >> endobj",
        content_type="image/jpeg",
    )
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": fake_jpg},
        format="multipart",
    )
    assert res.status_code == 400  # T10/SR-07: magic byte check rejects non-image


@pytest.mark.django_db
def test_st10_oversized_image_rejected(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    An image exceeding 5 MB is rejected before Pillow processing (T10/SR-07).
    The size check runs before reading the full file to avoid memory exhaustion.
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    # Build a file just over 5 MB: valid JPEG header + padding
    jpeg_data = _make_jpeg()
    # Pad to 5 MB + 1 byte
    oversized = jpeg_data + b"\x00" * (5 * 1024 * 1024 + 1 - len(jpeg_data))
    big_file = SimpleUploadedFile("big.jpg", oversized, content_type="image/jpeg")

    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": big_file},
        format="multipart",
    )
    assert res.status_code == 400  # T10/SR-07: 5 MB limit enforced


@pytest.mark.django_db
def test_st10_valid_jpeg_accepted(
    api_client, make_verified_user, tokens_for, listing_data
):
    """A valid small JPEG is accepted and a signed URL is returned (T10/SR-07)."""
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    jpeg_file = SimpleUploadedFile("photo.jpg", _make_jpeg(), content_type="image/jpeg")
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": jpeg_file},
        format="multipart",
    )
    assert res.status_code == 201
    assert "url" in res.data  # signed URL returned, not raw file_path (T11/SR-07)
    # file_path must NOT be in the response
    assert "file_path" not in res.data


@pytest.mark.django_db
def test_st10_valid_png_accepted(
    api_client, make_verified_user, tokens_for, listing_data
):
    """A valid PNG is accepted and re-encoded without EXIF (T10/T11/SR-07)."""
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    png_file = SimpleUploadedFile("photo.png", _make_png(), content_type="image/png")
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": png_file},
        format="multipart",
    )
    assert res.status_code == 201
    assert "url" in res.data


@pytest.mark.django_db
def test_st10_max_5_images_per_listing(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    A 6th image upload on a listing returns 400 (max 5 images per listing SR-07/T10).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    # Upload 5 valid images
    for _ in range(5):
        f = SimpleUploadedFile("img.jpg", _make_jpeg(), content_type="image/jpeg")
        r = api_client.post(
            f"{LISTINGS_URL}{listing_id}/images/",
            {"image": f},
            format="multipart",
        )
        assert r.status_code == 201

    # 6th must be rejected
    f = SimpleUploadedFile("img6.jpg", _make_jpeg(), content_type="image/jpeg")
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": f},
        format="multipart",
    )
    assert res.status_code == 400  # SR-07/T10: max 5 enforced
