"""
URL patterns for the listings app.

Endpoints:
  GET  /api/listings/categories/              – list active categories (public)
  GET  /api/listings/                         – browse / search (public, paginated)
  POST /api/listings/                         – create listing (auth + verified)
  GET  /api/listings/<pk>/                    – retrieve listing (public)
  PATCH/DELETE /api/listings/<pk>/            – update/soft-delete (owner only)
  POST /api/listings/<pk>/images/             – upload image (owner only)
  DELETE /api/listings/<pk>/images/<img_pk>/  – delete image (owner only)
  GET  /api/listings/images/<token>/          – serve signed image URL (public)
"""

from django.urls import path

from listings.views import (
    CategoryListView,
    ImageServeView,
    ListingDetailView,
    ListingImageDeleteView,
    ListingImageUploadView,
    ListingListCreateView,
)

urlpatterns = [
    path("listings/categories/", CategoryListView.as_view(), name="category-list"),
    path("listings/", ListingListCreateView.as_view(), name="listing-list-create"),
    path("listings/<uuid:pk>/", ListingDetailView.as_view(), name="listing-detail"),
    path(
        "listings/<uuid:pk>/images/",
        ListingImageUploadView.as_view(),
        name="listing-image-upload",
    ),
    path(
        "listings/<uuid:pk>/images/<uuid:image_pk>/",
        ListingImageDeleteView.as_view(),
        name="listing-image-delete",
    ),
    # Signed image serve – token is a URL-safe base64 Django signing string (T11/SR-07)
    path("listings/images/<str:token>/", ImageServeView.as_view(), name="image-serve"),
]
