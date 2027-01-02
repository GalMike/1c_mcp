"""Проверка адресов возврата и привязка формы входа к запросу OAuth2."""

import re
import secrets
from dataclasses import dataclass
from time import monotonic
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

from pydantic import AnyHttpUrl


_LOOPBACK = re.compile(r"(localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?", re.ASCII | re.IGNORECASE)
CLIENT_PREFIX = "mcp-dcr-"


def is_local(uri: str) -> bool:
	parts = urlsplit(uri)
	return parts.scheme in ("http", "https") and bool(_LOOPBACK.fullmatch(parts.netloc))


def valid_redirect(uri: str) -> bool:
	if (not isinstance(uri, str) or not uri or len(uri) > 2048 or not uri.isprintable()
			or any(c in uri for c in " \\#") or re.search(r"%(?![0-9a-fA-F]{2})", uri)):
		return False
	try:
		parts = urlsplit(uri)
		if (not parts.scheme or parts.username is not None or parts.port == 0
				or parts.netloc.endswith(":") or "%" in parts.netloc):
			return False
		# Параметры ответа добавляет только сервер.
		if any(key in {"code", "state", "iss", "error"} for key, _ in parse_qsl(parts.query, keep_blank_values=True)):
			return False
		if parts.scheme in ("http", "https"):
			if not parts.hostname or (parts.scheme == "http" and not is_local(uri)):
				return False
			AnyHttpUrl(uri)
			return True
		# Схемы нативных приложений вида app:/callback и app://oauth/callback.
		return (parts.scheme not in {"javascript", "data", "file", "vbscript", "blob", "about", "ftp", "intent"}
				and bool(parts.netloc or parts.path.startswith("/")))
	except ValueError:
		return False


def destination(uri: str) -> str:
	parts = urlsplit(uri)
	if parts.scheme in ("http", "https"):
		return AnyHttpUrl(uri).host
	return f"Схема приложения {parts.scheme}:"


def _without_local_port(uri: str) -> str:
	if not is_local(uri):
		return uri
	parts = urlsplit(uri)
	host = _LOOPBACK.fullmatch(parts.netloc).group(1)
	return uri.replace("://" + parts.netloc, "://" + host, 1)


def parse_allowed(value: Optional[str]) -> set[str]:
	value = (value or "").strip()
	if not value:
		return set()
	if "*" in value:
		raise ValueError("MCP_OAUTH2_ALLOWED_REDIRECT_URIS: шаблоны с * не поддерживаются. "
						 "Для входа с подтверждением оставьте список пустым.")
	allowed = {item.strip() for item in value.split(",")}
	if not all(valid_redirect(uri) for uri in allowed):
		raise ValueError("MCP_OAUTH2_ALLOWED_REDIRECT_URIS: проверьте адреса возврата. "
						 "Для внешних веб-адресов требуется HTTPS.")
	return allowed


@dataclass(frozen=True)
class Login:
	client_id: str
	redirect_uri: str
	state: Optional[str]
	challenge: str
	issuer: str
	expires: float


class RedirectPolicy:
	def __init__(self, value: Optional[str]):
		self.allowed = parse_allowed(value)
		self.clients = {}
		self.pending = {}

	def register(self, uris: list[str]) -> str:
		client_id = CLIENT_PREFIX + secrets.token_urlsafe(24)
		# Ограничиваем память, занимаемую публичной регистрацией.
		if len(self.clients) >= 4096:
			self.clients.pop(next(iter(self.clients)))
		self.clients[client_id] = tuple(_without_local_port(uri) for uri in uris)
		return client_id

	def permits(self, client_id: str, uri: str) -> bool:
		if not valid_redirect(uri):
			return False
		without_port = _without_local_port(uri)
		# Администратор может зафиксировать порт или опустить его для локального агента.
		if self.allowed and uri not in self.allowed and without_port not in self.allowed:
			return False
		if client_id.startswith(CLIENT_PREFIX):
			return without_port in self.clients.get(client_id, ())
		# Ранее выданный общий ID и заранее настроенные клиенты.
		return client_id == "mcp-public-client" or bool(self.allowed) or is_local(uri)

	def begin(self, client_id, uri, state, challenge, issuer):
		tx = secrets.token_urlsafe(32)
		if len(self.pending) >= 1024:
			self.pending.pop(next(iter(self.pending)))
		self.pending[tx] = Login(client_id, uri, state, challenge, issuer, monotonic() + 300)
		return tx

	def lookup(self, tx: str) -> Optional[Login]:
		login = self.pending.get(tx)
		if login and (login.expires <= monotonic() or not self.permits(login.client_id, login.redirect_uri)):
			self.pending.pop(tx, None)
			return None
		return login

	def consume(self, tx: str) -> bool:
		return bool(self.lookup(tx) and self.pending.pop(tx, None))
