from datetime import timedelta
import logging

from django.views.decorators.csrf import csrf_protect
from django.utils.decorators import method_decorator
from django.contrib.auth import get_user_model
from django.middleware.csrf import get_token
from django.core.mail import send_mail
from django.utils import timezone
from django.conf import settings
from django.core import signing

from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework import status

from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import (
    EmailVerificationSerializer,
    LoginSerializer,
    PasswordChangeSerializer,
    ProfileUpdateSerializer,
    RegisterSerializer,
    ResendVerificationSerializer,
    UserSerializer,
)


User = get_user_model()
logger = logging.getLogger(__name__)

VERIFICATION_SALT = "accounts.email-verification"
VERIFICATION_MAX_AGE = 60 * 60 * 24


def set_refresh_cookie(response, refresh_token):
    refresh_lifetime = settings.SIMPLE_JWT["REFRESH_TOKEN_LIFETIME"]

    response.set_cookie(
        key = "refresh_token",
        value = str(refresh_token),
        max_age = int(refresh_lifetime.total_seconds()),
        httponly = True,
        secure = not settings.DEBUG,
        samesite = getattr(
            settings,
            "REFRESH_COOKIE_SAMESITE",
            "Lax",
        ),
        path = "/api/v1/account/",
    )


def clear_refresh_cookie(response):
    response.delete_cookie(
        key = "refresh_token",
        path = "/api/v1/account/",
        samesite = getattr(
            settings,
            "REFRESH_COOKIE_SAMESITE",
            "Lax",
        ),
    )


def set_csrf_cookie(response, request):
    response.set_cookie(
        key = settings.CSRF_COOKIE_NAME,
        value = get_token(request),
        secure = not settings.DEBUG,
        samesite = getattr(settings, "CSRF_COOKIE_SAMESITE", "Lax"),
    )


def send_verification_email(user):
    token = signing.dumps(
        {"user_id": str(user.pk)},
        salt = VERIFICATION_SALT,
    )

    send_mail(
        subject = "Verify your API Manager account",
        message = (
            "Welcome to API Manager!\n\n"
            "Use the following verification token to verify your email:\n\n"
            f"{token}\n\n"
            "This token expires in 24 hours."
        ),
        from_email = settings.DEFAULT_FROM_EMAIL,
        recipient_list = [user.email],
        fail_silently = False,
    )


class RegisterView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        user = serializer.save()

        try:
            send_verification_email(user)
        except Exception:
            logger.exception(
                "Could not send verification email to user %s",
                user.pk,
            )

            return Response(
                {
                    "detail": (
                        "Your account was created, but the verification "
                        "email could not be sent. Please contact support."
                    ),
                    "user": UserSerializer(user).data,
                },
                status = status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(
            {
                "detail": (
                    "Account created. Check your email "
                    "for the verification token."
                ),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_201_CREATED,
        )


class VerifyEmailView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = EmailVerificationSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        token = serializer.validated_data["token"]

        try:
            payload = signing.loads(
                token,
                salt = VERIFICATION_SALT,
                max_age = VERIFICATION_MAX_AGE,
            )
        except signing.SignatureExpired:
            return Response(
                {"detail": "Verification token has expired."},
                status = status.HTTP_400_BAD_REQUEST,
            )
        except signing.BadSignature:
            return Response(
                {"detail": "Invalid verification token."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = User.objects.get(pk = payload["user_id"])
        except (User.DoesNotExist, KeyError, ValueError):
            return Response(
                {"detail": "Invalid verification token."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        if user.status == User.Status.SUSPENDED:
            return Response(
                {"detail": "This account is suspended."},
                status = status.HTTP_403_FORBIDDEN,
            )

        if user.email_verified:
            return Response(
                {"detail": "Email is already verified."},
                status = status.HTTP_200_OK,
            )

        user.email_verified = True
        user.status = User.Status.ACTIVE
        user.save(update_fields = ["email_verified", "status", "updated_at"])

        return Response(
            {
                "detail": "Email verified successfully. You can now log in."
            },
            status = status.HTTP_200_OK,
        )

class ResendVerificationView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = ResendVerificationSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        email = serializer.validated_data["email"]

        user = User.objects.filter(email__iexact = email).first()

        # Return the same response whether the account exists or not.
        # This avoids revealing registered email addresses.
        if (
            user
            and not user.email_verified
            and user.status == User.Status.PENDING
        ):
            try:
                send_verification_email(user)
            except Exception:
                logger.exception(
                    "Could not resend verification email to user %s",
                    user.pk,
                )

                return Response(
                    {"detail": "Unable to send verification email right now."},
                    status = status.HTTP_503_SERVICE_UNAVAILABLE,
                )

        return Response(
            {
                "detail": (
                    "If an eligible account exists, "
                    "a verification email has been sent."
                )
            },
            status = status.HTTP_200_OK,
        )

class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        user = serializer.validated_data["user"]

        refresh = RefreshToken.for_user(user)

        response = Response(
            {
                "detail": "Login successful.",
                "access": str(refresh.access_token),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_200_OK,
        )

        set_refresh_cookie(response, refresh)
        set_csrf_cookie(response, request)

        return response


@method_decorator(csrf_protect, name = "dispatch")
class RefreshView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        raw_token = request.COOKIES.get("refresh_token")

        if not raw_token:
            return Response(
                {"detail": "Refresh token is missing."},
                status = status.HTTP_401_UNAUTHORIZED,
            )

        try:
            old_refresh = RefreshToken(raw_token)
            user_id_field = settings.SIMPLE_JWT.get(
                "USER_ID_CLAIM",
                "user_id",
            )
            user_id = old_refresh[user_id_field]

            user = User.objects.get(
                **{
                    settings.SIMPLE_JWT.get("USER_ID_FIELD", "id"): user_id
                }
            )

            if not user.is_active:
                old_refresh.blacklist()

                response = Response(
                    {"detail": "This account is not active."},
                    status = status.HTTP_403_FORBIDDEN,
                )
                clear_refresh_cookie(response)
                return response

            old_refresh.blacklist()
            new_refresh = RefreshToken.for_user(user)

            response = Response(
                {"access": str(new_refresh.access_token)},
                status = status.HTTP_200_OK,
            )

            set_refresh_cookie(response, new_refresh)
            set_csrf_cookie(response, request)

            return response

        except (TokenError, User.DoesNotExist, KeyError, ValueError):
            response = Response(
                {"detail": "Refresh token is invalid or expired."},
                status = status.HTTP_401_UNAUTHORIZED,
            )
            clear_refresh_cookie(response)
            return response

@method_decorator(csrf_protect, name = "dispatch")
class LogoutView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        raw_token = request.COOKIES.get("refresh_token")

        if raw_token:
            try:
                RefreshToken(raw_token).blacklist()
            except TokenError:
                pass

        response = Response(
            {"detail": "Logout successful."},
            status = status.HTTP_200_OK,
        )

        clear_refresh_cookie(response)
        return response


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)

    def patch(self, request):
        serializer = ProfileUpdateSerializer(
            request.user,
            data = request.data,
            partial = True,
        )
        serializer.is_valid(raise_exception = True)
        serializer.save()

        return Response(UserSerializer(request.user).data)


class PasswordChangeView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = PasswordChangeSerializer(
            data = request.data,
            context = {"request": request},
        )
        serializer.is_valid(raise_exception = True)

        request.user.set_password(
            serializer.validated_data["new_password"]
        )
        request.user.save(update_fields = ["password", "updated_at"])

        response = Response(
            {"detail": "Password changed successfully."},
            status = status.HTTP_200_OK,
        )

        raw_token = request.COOKIES.get("refresh_token")
        if raw_token:
            try:
                RefreshToken(raw_token).blacklist()
            except TokenError:
                pass

        clear_refresh_cookie(response)
        return response
