"""Payment integrations.

Active channel: **Paddle Billing** (``app/payments/paddle_client.py``).
It uses only ``httpx`` + stdlib ``hmac`` -- zero ``pip install``, and manual
signature verification because Paddle's Python SDK Verifier is Flask/Django
specific.

Creem and Stripe exports are kept for legacy compatibility: their modules and
tests still exist, but no request path calls them any more. Keeping them costs
nothing and makes a rollback to a previous deployment a file-only change.

Note: ``verify_webhook_signature`` still refers to the Creem implementation
for backwards compatibility. New code should use the explicitly named
``verify_paddle_webhook_signature``.
"""

from app.payments.creem_client import (  # legacy
    CreemConfigurationError,
    CreemGatewayError,
    create_checkout,
    create_webhook_endpoint,
    is_creem_configured,
    is_test_mode,
    verify_webhook_signature,
    webhook_secret_configured,
)
from app.payments.paddle_client import (
    LIVE_BASE as PADDLE_LIVE_BASE,
    SANDBOX_BASE as PADDLE_SANDBOX_BASE,
    PaddleConfigurationError,
    PaddleGatewayError,
    api_base as paddle_api_base,
    create_checkout as create_paddle_checkout,
    create_notification_setting,
    is_paddle_configured,
    is_sandbox as paddle_is_sandbox,
    parse_signature_header,
    verify_webhook_signature as verify_paddle_webhook_signature,
    webhook_secret_configured as paddle_webhook_secret_configured,
)
from app.payments.stripe_client import (  # legacy
    StripeConfigurationError,
    StripeGatewayError,
    create_checkout_session,
    is_stripe_configured,
    verify_webhook_signature as verify_stripe_webhook_signature,
)

__all__ = [
    "CreemConfigurationError",
    "CreemGatewayError",
    "PADDLE_LIVE_BASE",
    "PADDLE_SANDBOX_BASE",
    "PaddleConfigurationError",
    "PaddleGatewayError",
    "StripeConfigurationError",
    "StripeGatewayError",
    "create_checkout",
    "create_checkout_session",
    "create_notification_setting",
    "create_paddle_checkout",
    "create_webhook_endpoint",
    "is_creem_configured",
    "is_paddle_configured",
    "is_stripe_configured",
    "is_test_mode",
    "paddle_api_base",
    "paddle_is_sandbox",
    "paddle_webhook_secret_configured",
    "parse_signature_header",
    "verify_paddle_webhook_signature",
    "verify_stripe_webhook_signature",
    "verify_webhook_signature",
    "webhook_secret_configured",
]
