"""
Serializers for listings, categories, and images.

Security notes
--------------
T3  / SR-03 : seller is set from request.user; never accepted from client.
T4  / SR-04 : price is a write field on ListingWriteSerializer but MUST be
              read from the Listing model when creating/pricing an order.
              The serializer only validates the initial listing price.
T7  / SR-07 : search/filter values are validated and length-capped before
              being passed to ORM lookups; no raw SQL anywhere.
T9  / SR-09 : Only district/sector are exposed.  Phone numbers are excluded
              from all public serializer outputs.
T10 / SR-07 : Image uploads are validated and re-encoded via listings.images.
T11 / SR-07 : file_path is never serialized; images are returned as signed URLs.
"""

import logging

from rest_framework import serializers

from listings.images import make_image_url
from listings.models import Category, Listing, ListingImage

logger = logging.getLogger("sokolink")

# Maximum search query length – prevents resource exhaustion (T7/SR-11)
MAX_QUERY_LENGTH = 200


# ---------------------------------------------------------------------------
# Category
# ---------------------------------------------------------------------------


class CategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Category
        fields = ["id", "name", "slug"]


# ---------------------------------------------------------------------------
# ListingImage (read – signed URL)
# ---------------------------------------------------------------------------


class ListingImageSerializer(serializers.ModelSerializer):
    """
    Read-only representation of a listing image.

    url is a short-lived signed URL generated from file_path (T11/SR-07).
    file_path is intentionally excluded from the output.
    """

    url = serializers.SerializerMethodField()

    class Meta:
        model = ListingImage
        fields = ["id", "display_order", "url"]

    def get_url(self, obj):
        request = self.context.get("request")
        if request is None:
            return None
        return make_image_url(request, obj.file_path)  # T11/SR-07: signed URL only


# ---------------------------------------------------------------------------
# Listing – read (public / detail view)
# ---------------------------------------------------------------------------


class ListingReadSerializer(serializers.ModelSerializer):
    """
    Public read representation of a listing.

    Excludes: seller phone (T9/SR-09), file_path (T11/SR-07).
    Includes: seller_id + seller_name so buyers can navigate to seller profiles
    without exposing the seller's phone number.
    """

    category = CategorySerializer(read_only=True)
    images = ListingImageSerializer(many=True, read_only=True)
    seller_id = serializers.UUIDField(source="seller.id", read_only=True)
    seller_name = serializers.CharField(source="seller.display_name", read_only=True)

    class Meta:
        model = Listing
        fields = [
            "id",
            "title",
            "description",
            "price",
            "condition",
            "status",
            "category",
            "district",
            "sector",
            "seller_id",
            "seller_name",
            "view_count",
            "created_at",
            "updated_at",
            "images",
        ]
        # seller phone is never serialized (T9/SR-09)


# ---------------------------------------------------------------------------
# Listing – write (create / partial update)
# ---------------------------------------------------------------------------


class ListingWriteSerializer(serializers.ModelSerializer):
    """
    Writable serializer for listing creation and updates.

    seller is always set from request.user (T3/SR-03); it is not an input field.
    status is set by the view (auto PENDING_REVIEW for first 3 listings; T1).
    """

    class Meta:
        model = Listing
        fields = [
            "title",
            "description",
            "price",
            "condition",
            "category",
            "district",
            "sector",
        ]

    def validate_title(self, value):
        """Strip leading/trailing whitespace; enforce non-empty."""
        value = value.strip()
        if not value:
            raise serializers.ValidationError("Title cannot be blank.")
        return value

    def validate_price(self, value):
        """Price must be positive (T4/SR-04: server-side validation)."""
        if value <= 0:
            raise serializers.ValidationError("Price must be greater than 0.")
        return value

    def validate_description(self, value):
        return value.strip()

    def validate_district(self, value):
        value = value.strip()
        if not value:
            raise serializers.ValidationError("District is required.")
        return value

    def validate_sector(self, value):
        return value.strip()


# ---------------------------------------------------------------------------
# Listing – search / filter params (not a model serializer)
# ---------------------------------------------------------------------------


class ListingSearchParamsSerializer(serializers.Serializer):
    """
    Validates and sanitises query parameters for the listings search endpoint.
    All values are sanitised before being used in ORM lookups (T7/SR-07).
    """

    q = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=MAX_QUERY_LENGTH,  # T7/SR-07: cap length before ORM lookup
    )
    category = serializers.IntegerField(required=False, min_value=1)
    district = serializers.CharField(required=False, max_length=60, allow_blank=True)
    min_price = serializers.DecimalField(
        required=False, max_digits=12, decimal_places=2, min_value=0
    )
    max_price = serializers.DecimalField(
        required=False, max_digits=12, decimal_places=2, min_value=0
    )
    page = serializers.IntegerField(required=False, min_value=1, default=1)
    page_size = serializers.IntegerField(
        required=False, min_value=1, max_value=100, default=20
    )
