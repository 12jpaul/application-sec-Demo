"""
ST-11 – EXIF / metadata leakage via uploaded images.

Threat : T11 (GPS coordinates and device info exposed in image EXIF)
Control: process_image_upload() re-encodes with Pillow without passing any
         EXIF data, which strips all EXIF from the saved file (T11/SR-07).
         file_path is never returned; images are served via signed URLs.

Pass when:
  - A JPEG uploaded with EXIF metadata has zero EXIF in the saved file.
  - The API response contains a signed URL, not the raw file_path.
  - The signed URL token is different from the stored filename.
"""

import io

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image

from listings.models import Category, ListingImage

LISTINGS_URL = "/api/listings/"


@pytest.fixture
def category(db):
    return Category.objects.create(name="Photos", slug="photos", is_active=True)


@pytest.fixture
def listing_data(category):
    return {
        "title": "Camera Test",
        "description": "Testing EXIF stripping",
        "price": "5000.00",
        "condition": "used",
        "category": category.pk,
        "district": "Kigali",
        "sector": "Kicukiro",
    }


def _make_jpeg_with_exif() -> bytes:
    """
    Create a 10×10 JPEG that includes EXIF metadata (Make tag).
    Used to verify that the upload pipeline strips EXIF (T11/SR-07).
    """
    img = Image.new("RGB", (10, 10), color=(200, 100, 50))
    exif = img.getexif()
    exif[0x010F] = "TestCameraMake"  # Exif tag 271 = Make
    exif[0x0110] = "TestCameraModel"  # Exif tag 272 = Model

    buf = io.BytesIO()
    img.save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


@pytest.mark.django_db
def test_st11_exif_stripped_from_uploaded_jpeg(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    After uploading a JPEG with EXIF, the saved file has no EXIF metadata (T11/SR-07).
    Pillow re-encodes without copying EXIF, eliminating GPS and device info.
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    # Create listing
    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    assert res.status_code == 201
    listing_id = res.data["id"]

    # Upload JPEG with EXIF
    jpeg_with_exif = _make_jpeg_with_exif()
    f = SimpleUploadedFile("camera.jpg", jpeg_with_exif, content_type="image/jpeg")
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": f},
        format="multipart",
    )
    assert res.status_code == 201

    # Retrieve the saved file from MEDIA_ROOT and inspect with Pillow
    image_record = ListingImage.objects.get(listing_id=listing_id)
    import os

    saved_path = os.path.join(settings.MEDIA_ROOT, image_record.file_path)
    assert os.path.isfile(saved_path), "Saved image file not found"

    saved_img = Image.open(saved_path)
    exif_data = saved_img.getexif()

    # T11/SR-07: saved file must have no EXIF tags whatsoever
    assert len(exif_data) == 0, f"EXIF not stripped! Found tags: {dict(exif_data)}"


@pytest.mark.django_db
def test_st11_file_path_not_in_api_response(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    file_path (the internal storage path) must never appear in any API response.
    Only a signed URL token is returned (T11/SR-07).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    f = SimpleUploadedFile(
        "photo.jpg", _make_jpeg_with_exif(), content_type="image/jpeg"
    )
    res = api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": f},
        format="multipart",
    )
    assert res.status_code == 201

    # file_path must not appear in the image response
    assert (
        "file_path" not in res.data
    ), "file_path leaked in image upload response (T11)"

    # url must be present and be a signed token URL, not the raw filename
    assert "url" in res.data
    image_url = res.data["url"]
    # The URL must contain a signing token; the raw filename is a hex string
    # so if the filename appears literally in the URL it means it's not being signed
    image_record = ListingImage.objects.get(listing_id=listing_id)
    raw_path = image_record.file_path
    assert (
        raw_path not in image_url
    ), f"Raw file_path exposed in URL: {image_url!r} contains {raw_path!r} (T11)"


@pytest.mark.django_db
def test_st11_listing_detail_does_not_expose_file_path(
    api_client, make_verified_user, tokens_for, listing_data
):
    """
    Listing detail endpoint does not expose file_path in image objects (T11/SR-07).
    """
    user = make_verified_user()
    access, _ = tokens_for(user)
    api_client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")

    res = api_client.post(LISTINGS_URL, listing_data, format="json")
    listing_id = res.data["id"]

    f = SimpleUploadedFile(
        "photo.jpg", _make_jpeg_with_exif(), content_type="image/jpeg"
    )
    api_client.post(
        f"{LISTINGS_URL}{listing_id}/images/",
        {"image": f},
        format="multipart",
    )

    # Set listing to ACTIVE so it appears in public detail
    from listings.models import Listing

    Listing.objects.filter(pk=listing_id).update(status=Listing.Status.ACTIVE)

    res = api_client.get(f"{LISTINGS_URL}{listing_id}/")
    assert res.status_code == 200

    for image in res.data.get("images", []):
        assert (
            "file_path" not in image
        ), "file_path leaked in listing detail images (T11)"
        assert "url" in image
