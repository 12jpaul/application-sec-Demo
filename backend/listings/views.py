"""
Listing views: CRUD, image upload/delete, category list, search.

Security notes
--------------
T1  / SR-11 : ListingCreateThrottle limits new sellers to 5 listings/day.
              First 3 lifetime listings are set to PENDING_REVIEW (T1/SR-11).
T3  / SR-03 : Every mutating view scopes get_queryset() to seller=request.user
              so a non-owner receives 404 (not 403) — IDOR prevention.
T4  / SR-04 : price is validated by ListingWriteSerializer but NEVER trusted
              from the client when creating orders (see orders/views.py Phase 6).
T7  / SR-07 : Search uses ORM Q objects only; no raw SQL.  Query length is
              capped by ListingSearchParamsSerializer (MAX_QUERY_LENGTH=200).
T9  / SR-09 : Only district/sector in responses; seller phone excluded.
T10 / SR-07 : Image uploads go through listings.images.process_image_upload().
T11 / SR-07 : file_path is never returned; images served via signed URL.
T13 / SR-11 : ListingCreateThrottle + SearchThrottle enforce rate limits.
"""

import logging

from django.db.models import Q
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsPhoneVerified
from audit.models import AuditLog
from listings.images import (
    delete_image,
    process_image_upload,
    resolve_image_token,
    save_image,
)
from listings.models import Category, Listing, ListingImage
from listings.serializers import (
    CategorySerializer,
    ListingReadSerializer,
    ListingSearchParamsSerializer,
    ListingWriteSerializer,
)
from listings.throttles import ListingCreateThrottle, SearchThrottle

logger = logging.getLogger("sokolink.security")

# Maximum images per listing (SR-07/T10)
MAX_IMAGES_PER_LISTING = 5

# Number of first listings auto-set to PENDING_REVIEW (T1/SR-11)
PENDING_REVIEW_THRESHOLD = 3


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _client_ip(request):
    """Return the client IP for audit logging (NUM_PROXIES already applied by DRF)."""
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def _build_search_q(q: str) -> Q:
    """
    Build a Q object from a keyword query using ORM lookups only (T7/SR-07).
    MySQL FULLTEXT uses __search; SQLite (tests) uses __icontains.
    """
    if not q:
        return Q()
    from django.db import connection

    if connection.vendor == "mysql":
        return Q(title__search=q) | Q(description__search=q)
    # SQLite fallback for CI (no raw SQL — T7/SR-07)
    return Q(title__icontains=q) | Q(description__icontains=q)


# ---------------------------------------------------------------------------
# Category
# ---------------------------------------------------------------------------


class CategoryListView(APIView):
    """
    GET /api/listings/categories/
    Public – returns active categories (admin-managed; no create/update via API).
    """

    permission_classes = [AllowAny]

    def get(self, request):
        cats = Category.objects.filter(is_active=True).order_by("name")
        return Response(CategorySerializer(cats, many=True).data)


# ---------------------------------------------------------------------------
# Listing list + create
# ---------------------------------------------------------------------------


class ListingListCreateView(APIView):
    """
    GET  /api/listings/         – public browse (ACTIVE only, paginated, filtered)
    POST /api/listings/         – create listing (authenticated + phone verified)
    """

    # Throttles applied conditionally per method (see dispatch)
    def get_permissions(self):
        if self.request.method == "POST":
            return [IsAuthenticated(), IsPhoneVerified()]
        return [AllowAny()]

    def get_throttles(self):
        if self.request.method == "POST":
            return [ListingCreateThrottle()]
        return [SearchThrottle()]

    # --- Public browse ---

    def get(self, request):
        params_ser = ListingSearchParamsSerializer(data=request.query_params)
        if not params_ser.is_valid():
            return Response(params_ser.errors, status=status.HTTP_400_BAD_REQUEST)

        params = params_ser.validated_data
        qs = (
            Listing.objects.filter(status=Listing.Status.ACTIVE)
            .select_related("seller", "category")
            .prefetch_related("images")
        )

        # Keyword search (ORM only – T7/SR-07)
        if params.get("q"):
            qs = qs.filter(_build_search_q(params["q"]))

        # Category filter (validated integer PK – T7/SR-07)
        if params.get("category"):
            qs = qs.filter(category_id=params["category"])

        # District filter (validated string – T7/SR-07)
        if params.get("district"):
            qs = qs.filter(district__iexact=params["district"])

        # Price range (validated Decimals – T7/SR-07)
        if params.get("min_price") is not None:
            qs = qs.filter(price__gte=params["min_price"])
        if params.get("max_price") is not None:
            qs = qs.filter(price__lte=params["max_price"])

        # Pagination
        page = params["page"]
        page_size = params["page_size"]
        offset = (page - 1) * page_size
        total = qs.count()
        qs = qs.order_by("-created_at")[offset : offset + page_size]

        return Response(
            {
                "count": total,
                "page": page,
                "page_size": page_size,
                "results": ListingReadSerializer(
                    qs, many=True, context={"request": request}
                ).data,
            }
        )

    # --- Create ---

    def post(self, request):
        ser = ListingWriteSerializer(data=request.data)
        if not ser.is_valid():
            return Response(ser.errors, status=status.HTTP_400_BAD_REQUEST)

        # Determine status: first 3 lifetime listings → PENDING_REVIEW (T1/SR-11)
        lifetime_count = (
            Listing.objects.filter(seller=request.user)
            .exclude(status=Listing.Status.DELETED)
            .count()
        )
        auto_status = (
            Listing.Status.PENDING_REVIEW
            if lifetime_count < PENDING_REVIEW_THRESHOLD
            else Listing.Status.ACTIVE
        )

        # T3/SR-03: seller is ALWAYS set from request.user, never from request data
        listing = ser.save(seller=request.user, status=auto_status)

        # Mark user as seller (T3/SR-03: is_seller flag for ownership lookups)
        if not request.user.is_seller:
            from accounts.models import User

            User.objects.filter(pk=request.user.pk).update(is_seller=True)

        AuditLog.objects.create(
            actor=request.user,
            action=AuditLog.Action.LISTING_CREATED,
            target=listing,
            ip_address=_client_ip(request),
            extra={"listing_id": str(listing.pk), "status": auto_status},
        )
        logger.info(
            "Listing created: %s by user %s (status=%s)",
            listing.pk,
            request.user.pk,
            auto_status,
        )
        return Response(
            ListingReadSerializer(listing, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


# ---------------------------------------------------------------------------
# Listing detail + update + delete
# ---------------------------------------------------------------------------


class ListingDetailView(APIView):
    """
    GET    /api/listings/<pk>/  – public (ACTIVE only; owner sees own listing)
    PATCH  /api/listings/<pk>/  – update  (owner only → 404 for others; T3)
    DELETE /api/listings/<pk>/  – soft-delete (owner only; T3)
    """

    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return [IsAuthenticated(), IsPhoneVerified()]

    def _get_listing_for_owner(self, pk, user):
        """Return the listing or 404; scope to seller=user (T3/SR-03)."""
        try:
            return Listing.objects.get(pk=pk, seller=user)
        except Listing.DoesNotExist:
            return None

    def get(self, request, pk):
        # Public: only ACTIVE listings visible; owner sees all statuses
        try:
            if request.user and request.user.is_authenticated:
                # Try owner view first (all statuses)
                try:
                    listing = (
                        Listing.objects.select_related("seller", "category")
                        .prefetch_related("images")
                        .get(pk=pk, seller=request.user)
                    )
                except Listing.DoesNotExist:
                    # Fall through to public view
                    listing = (
                        Listing.objects.select_related("seller", "category")
                        .prefetch_related("images")
                        .get(pk=pk, status=Listing.Status.ACTIVE)
                    )
            else:
                listing = (
                    Listing.objects.select_related("seller", "category")
                    .prefetch_related("images")
                    .get(pk=pk, status=Listing.Status.ACTIVE)
                )
        except Listing.DoesNotExist:
            return Response(status=status.HTTP_404_NOT_FOUND)

        # Increment view counter atomically (non-critical; ignore race)
        Listing.objects.filter(pk=pk).update(view_count=listing.view_count + 1)

        return Response(
            ListingReadSerializer(listing, context={"request": request}).data
        )

    def patch(self, request, pk):
        listing = self._get_listing_for_owner(pk, request.user)
        if listing is None:
            return Response(status=status.HTTP_404_NOT_FOUND)  # T3: 404 not 403

        ser = ListingWriteSerializer(listing, data=request.data, partial=True)
        if not ser.is_valid():
            return Response(ser.errors, status=status.HTTP_400_BAD_REQUEST)

        updated = ser.save()
        AuditLog.objects.create(
            actor=request.user,
            action=AuditLog.Action.LISTING_UPDATED,
            target=updated,
            ip_address=_client_ip(request),
            extra={"fields": list(request.data.keys())},
        )
        return Response(
            ListingReadSerializer(updated, context={"request": request}).data
        )

    def delete(self, request, pk):
        listing = self._get_listing_for_owner(pk, request.user)
        if listing is None:
            return Response(status=status.HTTP_404_NOT_FOUND)  # T3: 404 not 403

        # Soft-delete: set status=DELETED; images remain for audit trail
        Listing.objects.filter(pk=pk).update(status=Listing.Status.DELETED)
        AuditLog.objects.create(
            actor=request.user,
            action=AuditLog.Action.LISTING_DELETED,
            target=listing,
            ip_address=_client_ip(request),
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Image upload
# ---------------------------------------------------------------------------


class ListingImageUploadView(APIView):
    """
    POST /api/listings/<pk>/images/
    Upload an image for a listing owned by the authenticated user.

    Pipeline: type check → size check → Pillow re-encode → EXIF strip →
    random filename → save to MEDIA_ROOT → record ListingImage (T10/T11/SR-07).
    """

    permission_classes = [IsAuthenticated, IsPhoneVerified]

    def post(self, request, pk):
        # T3/SR-03: scope to seller=request.user; non-owners get 404
        try:
            listing = Listing.objects.get(pk=pk, seller=request.user)
        except Listing.DoesNotExist:
            return Response(status=status.HTTP_404_NOT_FOUND)

        # Max 5 images per listing (SR-07/T10)
        current_count = listing.images.count()
        if current_count >= MAX_IMAGES_PER_LISTING:
            return Response(
                {"detail": f"Maximum {MAX_IMAGES_PER_LISTING} images per listing."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        uploaded = request.FILES.get("image")
        if uploaded is None:
            return Response(
                {"detail": "No image file provided. Use field name 'image'."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Run upload pipeline (T10/T11/SR-07)
        from django.core.exceptions import ValidationError as DjangoValidationError

        try:
            image_bytes, filename = process_image_upload(uploaded)
        except DjangoValidationError as exc:
            return Response({"detail": exc.message}, status=status.HTTP_400_BAD_REQUEST)

        # Persist to disk
        file_path = save_image(image_bytes, filename)

        # Record in DB
        display_order = current_count  # 0-based
        image = ListingImage.objects.create(
            listing=listing,
            file_path=file_path,
            display_order=display_order,
        )

        from listings.serializers import ListingImageSerializer

        return Response(
            ListingImageSerializer(image, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


# ---------------------------------------------------------------------------
# Image delete
# ---------------------------------------------------------------------------


class ListingImageDeleteView(APIView):
    """
    DELETE /api/listings/<pk>/images/<image_pk>/
    Remove an image from a listing owned by the authenticated user.
    """

    permission_classes = [IsAuthenticated, IsPhoneVerified]

    def delete(self, request, pk, image_pk):
        # T3/SR-03: scope to seller=request.user
        try:
            listing = Listing.objects.get(pk=pk, seller=request.user)
        except Listing.DoesNotExist:
            return Response(status=status.HTTP_404_NOT_FOUND)

        try:
            image = ListingImage.objects.get(pk=image_pk, listing=listing)
        except ListingImage.DoesNotExist:
            return Response(status=status.HTTP_404_NOT_FOUND)

        # Remove from disk and DB
        delete_image(image.file_path)
        image.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Image serve (signed URL)
# ---------------------------------------------------------------------------


class ImageServeView(APIView):
    """
    GET /api/listings/images/<token>/
    Serve a private listing image via its signed URL token (T11/T3/SR-07).
    Tokens expire after IMAGE_URL_TTL seconds (default 1 hour).
    """

    permission_classes = [AllowAny]

    def get(self, request, token):
        import os

        from django.conf import settings
        from django.http import FileResponse

        file_path = resolve_image_token(token)
        if file_path is None:
            return Response(status=status.HTTP_404_NOT_FOUND)  # T11: expired/invalid

        full_path = os.path.join(settings.MEDIA_ROOT, file_path)
        if not os.path.isfile(full_path):
            return Response(status=status.HTTP_404_NOT_FOUND)

        content_type = "image/jpeg" if file_path.endswith(".jpg") else "image/png"
        return FileResponse(open(full_path, "rb"), content_type=content_type)
