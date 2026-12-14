"""
Rate-throttling classes for listing endpoints.

ListingCreateThrottle – 5 listings per day per authenticated user.
                        New-seller spam prevention: limits the volume of listings
                        a newly registered seller can post in one day (T1/SR-11).

SearchThrottle        – 60 search requests per minute per IP.
                        Prevents bulk-scraping of the listings catalogue (T7/SR-11).
"""

from rest_framework.throttling import SimpleRateThrottle


class ListingCreateThrottle(SimpleRateThrottle):
    """
    5 listing creations per day per authenticated user (T1/SR-11).

    New sellers are limited to 5 listings per day to prevent spam accounts
    from flooding the marketplace.  The cache key is the user PK so each
    seller has an independent counter.
    """

    scope = "listing_create"

    def get_cache_key(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return None  # falls through to default anon throttle
        return self.cache_format % {
            "scope": self.scope,
            "ident": str(request.user.pk),
        }


class SearchThrottle(SimpleRateThrottle):
    """
    60 search requests per minute per IP – prevents bulk catalogue scraping (T7/SR-11).
    """

    scope = "search"

    def get_cache_key(self, request, view):
        return self.cache_format % {
            "scope": self.scope,
            "ident": self.get_ident(request),
        }
