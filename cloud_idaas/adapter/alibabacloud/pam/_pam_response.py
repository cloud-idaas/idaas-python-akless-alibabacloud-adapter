"""Validate the PAM transport and preserve safe response diagnostics."""

import json
import re
from collections.abc import Mapping
from concurrent.futures import CancelledError
from decimal import Decimal
from urllib.parse import urlsplit

from cloud_idaas.core import (
    CacheException,
    ClientException,
    ConcurrentOperationException,
    CredentialException,
    HttpException,
    ServerException,
)
from cloud_idaas.core.http._diagnostics import copy_http_error
from cloud_idaas.core.http.default_http_client import DefaultHttpClient
from cloud_idaas.core.http.http_response import HttpResponse
from cloud_idaas.core.util import sanitize_diagnostic

try:
    import cloud_idaas.core.http._retry_hint as _retry_metadata
except ModuleNotFoundError as error:
    if error.name != "cloud_idaas.core.http._retry_hint":
        raise
    _retry_metadata = None

if _retry_metadata is not None:
    from cloud_idaas.core.http import _response as _core_response

    _response_body_transport_failure = getattr(_core_response, "_response_body_transport_failure", None)
else:
    _response_body_transport_failure = None

_SENSITIVE_ALIAS_VALUE = re.compile(
    r"""(?<![\w-])(["']?(?:secret[_-]?access[_-]?key|tmp[_-]?secret[_-]?(?:key|id)|"""
    r"""jwt[_-]?value|derived[_-]?short[_-]?token|access[_-]?token[_-]?value)["']?\s*[:=]\s*)"""
    r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"'，。；、,;&}\]]+)""",
    re.IGNORECASE,
)


def safe_message(value, secrets=()):
    if type(value) is not str:
        return None
    return sanitize_diagnostic(_SENSITIVE_ALIAS_VALUE.sub(r"\g<1><redacted>", value), secrets)


def https_endpoint(endpoint):
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("developer_api_endpoint cannot be empty")
    try:
        parsed = urlsplit(endpoint if "://" in endpoint else "https://" + endpoint)
        _ = parsed.port
        if (
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.username is None
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and not any(char.isspace() for char in endpoint)
        ):
            return parsed.netloc
    except ValueError:
        pass
    raise ValueError("PAM Developer API endpoint must be a valid HTTPS endpoint")


def _identifier(value, secrets):
    value = str(value) if isinstance(value, str) or type(value) is int else value
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value):
        if sanitize_diagnostic(value, secrets) != value:
            return None
        return value
    return None


def _error_code(value, secrets):
    code = _identifier(value, secrets)
    return code if code and re.fullmatch(r"(?:[A-Za-z][A-Za-z0-9._:-]{0,127}|[3-5][0-9]{2})", code) else None


def _fields(response, data, secrets):
    data = data if isinstance(data, dict) else {}
    raw_headers = getattr(response, "headers", None)
    headers = {name.lower(): value for name, value in raw_headers.items()} if isinstance(raw_headers, Mapping) else {}
    code = _error_code(
        data.get("error") or data.get("error_code") or data.get("Code") or data.get("code") or data.get("errorCode"),
        secrets,
    )
    request_id = next(
        (
            safe
            for value in (
                data.get("request_id"),
                data.get("RequestId"),
                data.get("requestId"),
                data.get("requestid"),
                data.get("RequestID"),
                headers.get("x-idaas-request-id"),
                headers.get("x-acs-request-id"),
                headers.get("x-acs-requestid"),
                headers.get("x-request-id"),
                headers.get("x-ca-request-id"),
                headers.get("request-id"),
            )
            if (safe := _identifier(value, secrets)) is not None
        ),
        None,
    )
    return code, request_id


def invalid_response(response, message, token, data=None, *, code=None):
    error_code, request_id = _fields(response, data, (token,))
    failure = CredentialException(code or error_code or "InvalidCredentialResponse", message, request_id=request_id)
    failure.status_code = response.status_code
    return failure


def _read_body(body):
    try:
        return json.loads(body, parse_float=Decimal)
    except (TypeError, ValueError, RecursionError):
        return None


def _response_failure(response, data, secrets):
    status = response.status_code
    code, request_id = _fields(response, data, secrets)
    fields = data if isinstance(data, dict) else {}
    detail = (
        fields.get("error_description")
        or fields.get("Message")
        or fields.get("message")
        or fields.get("errorDescription")
    )
    message = safe_message(detail, secrets)
    message = message.strip()[:1024] if message and message.strip() else "PAM role credential request failed"
    if type(status) is int and 400 <= status < 600:
        exception = ClientException if status < 500 else ServerException
        return exception(code or str(status), message, request_id, status)
    failure = CredentialException(code or "InvalidCredentialResponse", message, request_id=request_id)
    failure.status_code = status
    return failure


class PamHttpClient(DefaultHttpClient):
    @staticmethod
    def _response_error(status, body, headers, secrets):
        response = HttpResponse(status, body)
        response.headers = headers
        return _response_failure(response, _read_body(body), secrets)


def read_sts(response, token, vendor_key, required_fields):
    hint = (
        _retry_metadata.retry_hint(response.status_code, getattr(response, "headers", None), "pam")
        if _retry_metadata is not None
        else None
    )
    if response.status_code != 200:
        try:
            body = response.body
        except CancelledError:
            raise
        except Exception as error:
            failure = _response_failure(response, {}, (token,))
            if _response_body_transport_failure is not None:
                failure = _response_body_transport_failure(error, response.status_code, failure) or failure
        else:
            failure = _response_failure(response, _read_body(body), (token,))
        if _retry_metadata is not None:
            if hint is None and hasattr(_core_response, "_attach_throttling_retry_hint"):
                _core_response._attach_throttling_retry_hint(
                    failure, response.status_code, getattr(response, "headers", None), hint
                )
            else:
                _retry_metadata.attach_retry_hint(failure, hint)
        raise failure
    data = _read_body(response.body)
    credential = data.get("cloudAccountRoleAccessCredential") if isinstance(data, dict) else None
    if not credential and isinstance(data, dict) and data.get("code") in (401, "401"):
        _, request_id = _fields(response, data, (token,))
        raise ClientException("401", "PAM authentication failed", request_id, 401)
    sts = credential.get(vendor_key) if isinstance(credential, dict) else None
    if not isinstance(sts, dict) or any(
        not isinstance(sts.get(field), str) or not sts[field] or sts[field] != sts[field].strip()
        for field in required_fields
    ):
        raise invalid_response(response, "PAM returned an incomplete role credential", token, data)
    return data, credential, sts


def _status_code(error):
    status = getattr(error, "status_code", None)
    return status if type(status) is int and 100 <= status <= 599 else None


def _copy_refresh_failure(error, secrets, depth=0):
    if depth >= 3:
        return None
    if isinstance(error, ConcurrentOperationException):
        return ConcurrentOperationException(
            _identifier(error.error_code, secrets) or "RefreshTimeout",
            safe_message(error.error_message, secrets) or "Refresh timed out",
        )
    if isinstance(error, (ClientException, ServerException)):
        safe = copy_http_error(error, secrets)
        category = ServerException if isinstance(error, ServerException) else ClientException
        return category(
            _identifier(safe.error_code, secrets) or "PamRequestFailed",
            safe_message(safe.error_message, secrets) or "PAM request failed",
            _identifier(safe.request_id, secrets),
            _status_code(safe),
        )
    if isinstance(error, CredentialException):
        cause = _copy_refresh_failure(error.cause, secrets, depth + 1)
        detail = None if error.error_code == "CredentialSourceFailed" else safe_message(error.error_message, secrets)
        failure = CredentialException(
            _identifier(error.error_code, secrets) or "CredentialRefreshFailed",
            detail or "Unable to obtain PAM role credentials",
            cause=cause,
            request_id=_identifier(error.request_id, secrets) or getattr(cause, "request_id", None),
        )
        failure.status_code = _status_code(error) or _status_code(cause)
        failure.__cause__ = cause
        return failure
    if isinstance(error, HttpException):
        cause = _copy_refresh_failure(error.cause, secrets, depth + 1)
        failure = HttpException(safe_message(error.message, secrets) or "PAM transport failed", cause)
        failure.__cause__ = cause
        return failure
    return None


def get_cached_credential(cache, read_token):
    previous_token = read_token()
    try:
        return cache.get()
    except CacheException as error:
        # Refresh can replace the token while the cache is fetching the new credentials.
        secrets = tuple(token for token in (previous_token, read_token()) if isinstance(token, str) and token)
        cause = error.cause
        for _ in range(4):
            if not isinstance(cause, CacheException) or cause.cause is None:
                break
            cause = cause.cause
        cause = _copy_refresh_failure(cause, secrets)
        upstream_expired = isinstance(cause, CredentialException) and cause.error_code == "ExpiredCredential"
        cached_expired = getattr(error, "cached_credential_expired", False)
        if error.error_code == "ExpiredCredential" and (cached_expired or not upstream_expired):
            failure = CredentialException(
                "ExpiredCredential",
                "Cached credential has expired",
                cause=cause,
                request_id=getattr(cause, "request_id", None) or _identifier(error.request_id, secrets),
            )
            failure.status_code = _status_code(cause) or _status_code(error)
        elif isinstance(cause, HttpException):
            failure = CredentialException(
                "PamTransportError", cause.message, cause=cause, request_id=getattr(cause.cause, "request_id", None)
            )
            failure.status_code = _status_code(cause.cause)
        elif cause is not None:
            failure = cause
        else:
            failure = CredentialException(
                _identifier(error.error_code, secrets) or "CredentialRefreshFailed",
                safe_message(error.error_message, secrets) or "Unable to obtain PAM role credentials",
                request_id=_identifier(error.request_id, secrets),
            )
            failure.status_code = _status_code(error)
        if _retry_metadata is not None:
            _retry_metadata.copy_retry_metadata(error, failure)
    raise failure from failure.cause
