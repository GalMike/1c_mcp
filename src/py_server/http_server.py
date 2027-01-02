"""HTTP-сервер с поддержкой SSE и Streamable HTTP для MCP."""

import asyncio
import json
import logging
import secrets
from contextlib import asynccontextmanager
from html import escape
from time import time
from typing import Dict, Any, NamedTuple, Optional
from urllib.parse import urlencode, urlsplit

from pydantic import AnyHttpUrl
from fastapi import FastAPI, Request, Response, HTTPException, Form
from fastapi.responses import StreamingResponse, HTMLResponse, RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import httpx

from mcp.server.sse import SseServerTransport
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.models import InitializationOptions
from starlette.types import Scope, Receive, Send
from starlette.middleware.base import BaseHTTPMiddleware

from .mcp_server import MCPProxy, current_onec_credentials
from .onec_client import mask_unlock_code, mask_unlock_code_in_log
from .config import Config
from .auth.redirects import CLIENT_PREFIX, RedirectPolicy, destination, is_local, valid_redirect
from .auth import OAuth2Service, OAuth2Store


logger = logging.getLogger(__name__)


class OAuthURLs(NamedTuple):
	resource: str
	issuer: str


def _oauth_urls(url: str) -> OAuthURLs:
	"""Сохраняем идентификатор ресурса, нормализуем только адрес сервера авторизации."""
	parts = urlsplit(url)
	if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
			or parts.port == 0 or parts.netloc.endswith(":") or any(c in url for c in "?#\\")
			or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url)
			or "%" in parts.netloc):
		raise ValueError("Некорректный публичный URL OAuth2")

	# Разбираем отдельно от пути, чтобы сохранить его регистр и percent-encoding.
	origin = AnyHttpUrl(f"{parts.scheme}://{parts.netloc}")
	issuer = str(origin).rstrip("/") + parts.path.rstrip("/")
	return OAuthURLs(url.rstrip("/"), issuer)


class OAuth2BearerMiddleware(BaseHTTPMiddleware):
	"""Middleware для проверки Bearer токенов в режиме OAuth2."""
	
	def __init__(self, app, oauth2_service: Optional[OAuth2Service], auth_mode: str):
		super().__init__(app)
		self.oauth2_service = oauth2_service
		self.auth_mode = auth_mode
		self.protected_paths = ["/mcp/", "/sse"]
	
	async def dispatch(self, request: Request, call_next):
		"""Проверка авторизации для защищённых путей."""
		# Пропускаем, если auth_mode != oauth2
		if self.auth_mode != "oauth2":
			return await call_next(request)
		
		# Проверяем, является ли путь защищённым
		path = request.url.path
		is_protected = any(path.startswith(protected) for protected in self.protected_paths)
		
		if not is_protected:
			return await call_next(request)
		
		# Извлекаем Bearer token
		auth_header = request.headers.get("Authorization", "")
		if not auth_header.startswith("Bearer "):
			return JSONResponse(
				status_code=401,
				content={"error": "invalid_token"},
				headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
			)
		
		token = auth_header[7:]  # Убираем "Bearer "
		
		# Валидируем токен только через хранилище OAuth2.
		# Самодостаточные токены вида simple_base64(login:password) больше не принимаются:
		# они не отзываются при логауте и переживают перезапуск прокси.
		creds = self.oauth2_service.validate_access_token(token)

		if not creds:
			return JSONResponse(
				status_code=401,
				content={"error": "invalid_token"},
				headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
			)
		
		# Устанавливаем креденшилы в context var для этой сессии
		login, password = creds
		current_onec_credentials.set((login, password))
		
		# Передаём управление дальше
		response = await call_next(request)
		return response


class MCPHttpServer:
	"""HTTP-сервер для MCP с поддержкой SSE и Streamable HTTP."""
	
	def __init__(self, config: Config):
		"""Инициализация HTTP-сервера.
		
		Args:
			config: Конфигурация сервера
		"""
		self.config = config
		self.mcp_proxy = MCPProxy(config)
		
		# Создаем session manager для Streamable HTTP после создания MCP прокси
		self.streamable_session_manager = StreamableHTTPSessionManager(self.mcp_proxy.server)
		
		# Инициализация OAuth2 (если включено)
		self.oauth2_store: Optional[OAuth2Store] = None
		self.oauth2_service: Optional[OAuth2Service] = None
		if config.auth_mode == "oauth2":
			self.oauth2_store = OAuth2Store()
			self.oauth2_service = OAuth2Service(
				self.oauth2_store,
				code_ttl=config.oauth2_code_ttl,
				access_ttl=config.oauth2_access_ttl,
				refresh_ttl=config.oauth2_refresh_ttl
			)
			logger.info("OAuth2 авторизация включена")
			self._redirects = RedirectPolicy(config.oauth2_allowed_redirect_uris)
			self._public_urls = None
			if config.public_url:
				try:
					self._public_urls = _oauth_urls(config.public_url)
				except ValueError:
					raise ValueError("Некорректный MCP_PUBLIC_URL: ожидается HTTP(S) URL без учётных данных, query и fragment") from None
				if self._public_urls.issuer != config.public_url:
					logger.warning("OAuth2 issuer приведён к %s. Сохранённым подключениям может потребоваться повторный вход.", self._public_urls.issuer)
				if self._public_urls.issuer.startswith("http://"):
					logger.warning("Для OAuth2 по RFC 9207 требуется HTTPS. Проверьте MCP_PUBLIC_URL.")
			else:
				logger.warning("OAuth2 issuer зависит от Host и схемы запроса. За обратным прокси задайте MCP_PUBLIC_URL.")
		
		self.app = FastAPI(
			title="1C MCP Proxy",
			description="MCP-прокси для взаимодействия с 1С",
			version=config.server_version,
			lifespan=self._lifespan
		)
		
		# Настройка CORS
		self.app.add_middleware(
			CORSMiddleware,
			allow_origins=config.cors_origins,
			allow_credentials=True,
			allow_methods=["*"],
			allow_headers=["*"],
		)
		
		# Добавляем OAuth2 middleware
		self.app.add_middleware(
			OAuth2BearerMiddleware,
			oauth2_service=self.oauth2_service,
			auth_mode=config.auth_mode
		)
		
		# Монтируем транспорты
		self._mount_transports()
		
		# Регистрация основных маршрутов
		self._register_routes()
	
	@asynccontextmanager
	async def _lifespan(self, app: FastAPI):
		"""Управление жизненным циклом приложения."""
		logger.debug("Запуск HTTP-сервера MCP")
		
		# Запускаем задачу очистки OAuth2 токенов (если включено)
		if self.oauth2_store:
			await self.oauth2_store.start_cleanup_task(interval=60)
		
		# Запускаем session manager для Streamable HTTP
		async with self.streamable_session_manager.run():
			yield
		
		# Останавливаем задачу очистки OAuth2
		if self.oauth2_store:
			await self.oauth2_store.stop_cleanup_task()
		
		logger.debug("Остановка HTTP-сервера MCP")
	
	def _create_sse_asgi(self):
		"""Создание чистого ASGI обработчика для SSE.

		Использует прямую работу с ASGI примитивами (scope/receive/send)
		вместо зависимости от Starlette Request и приватных атрибутов.
		"""
		# Создаем SSE транспорт для обработки сообщений
		sse_transport = SseServerTransport("/messages/")

		async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
			"""ASGI обработчик для SSE соединений."""
			# Обработка lifespan событий
			if scope["type"] == "lifespan":
				while True:
					message = await receive()
					if message["type"] == "lifespan.startup":
						await send({"type": "lifespan.startup.complete"})
					elif message["type"] == "lifespan.shutdown":
						await send({"type": "lifespan.shutdown.complete"})
						return

			# Обработка HTTP запросов
			if scope["type"] != "http":
				return

			# Нормализация пути: убираем префикс /sse
			path = scope["path"]
			if path.startswith("/sse"):
				path = path[4:]  # Убираем "/sse"
			if not path:
				path = "/"
			if path == "/messages":
				path = "/messages/"

			method = scope["method"]

			# Маршрутизация:
			# GET / -> SSE подключение
			# POST /messages -> отправка сообщений
			if method == "GET" and path == "/":
				logger.debug("Новое SSE подключение")
				try:
					# Подключаем SSE с использованием транспорта
					async with sse_transport.connect_sse(scope, receive, send) as streams:
						# Запускаем MCP сервер с потоками
						await self.mcp_proxy.server.run(
							streams[0],
							streams[1],
							self.mcp_proxy.get_initialization_options()
						)
				except Exception as e:
					logger.error(f"Ошибка в SSE обработчике: {e}")
					raise
				finally:
					logger.debug("SSE подключение закрыто")

			elif method == "POST" and path.startswith("/messages"):
				# Обработка POST сообщений через транспорт
				adjusted_scope = dict(scope)
				adjusted_scope["path"] = path
				if "raw_path" in adjusted_scope:
					adjusted_scope["raw_path"] = path.encode("utf-8")
				await sse_transport.handle_post_message(adjusted_scope, receive, send)

			else:
				# Неизвестный маршрут
				await send({
					"type": "http.response.start",
					"status": 404,
					"headers": [[b"content-type", b"text/plain"]],
				})
				await send({
					"type": "http.response.body",
					"body": b"Not Found",
				})

		return asgi
	
	def _create_streamable_http_asgi(self):
		"""Создание ASGI обработчика для Streamable HTTP."""
		
		async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
			"""ASGI обработчик для Streamable HTTP соединений."""
			logger.debug("Новое Streamable HTTP подключение")
			
			try:
				# Используем правильный API handle_request для ASGI
				await self.streamable_session_manager.handle_request(scope, receive, send)
			except Exception as e:
				logger.error(f"Ошибка в Streamable HTTP обработчике: {e}")
				raise
			finally:
				logger.debug("Streamable HTTP подключение закрыто")
		
		return asgi
	
	def _mount_transports(self):
		"""Монтирование транспортов MCP."""

		# Монтируем SSE транспорт на /sse
		sse_app = self._create_sse_asgi()
		self.app.mount("/sse", sse_app)

		# Монтируем Streamable HTTP транспорт на /mcp/ (с trailing slash для устранения 307 редиректов)
		streamable_app = self._create_streamable_http_asgi()
		self.app.mount("/mcp/", streamable_app)
	
	def _register_routes(self):
		"""Регистрация основных маршрутов."""
		
		@self.app.get("/")
		async def root():
			"""Корневой маршрут - перенаправляет на info."""
			endpoints = {
					"info": "/info",
					"health": "/health",
					"sse": "/sse",
					"streamable_http": "/mcp/"
				}
			if self.config.auth_mode == "oauth2":
				endpoints["oauth2"] = {
					"well_known_prm": "/.well-known/oauth-protected-resource",
					"well_known_as": "/.well-known/oauth-authorization-server",
					"register": "/register",
					"authorize": "/authorize",
					"token": "/token"
				}
			return {
				"message": "1C MCP Proxy Server",
				"endpoints": endpoints
			}
		
		@self.app.get("/info")
		async def info():
			"""Информационный маршрут."""
			return {
				"name": self.config.server_name,
				"version": self.config.server_version,
				"description": "MCP-прокси для взаимодействия с 1С",
				"endpoints": {
					"sse": "/sse",
					"messages": "/sse/messages/",
					"streamable_http": "/mcp/",
					"health": "/health",
					"info": "/info"
				},
				"transports": {
					"sse": {
						"endpoint": "/sse",
						"messages": "/sse/messages/"
					},
					"streamable_http": {
						"endpoint": "/mcp/"
					}
				}
			}
		
		@self.app.get("/health")
		async def health():
			"""Проверка здоровья сервера."""
			# Файловый транспорт: health означает доступность ПАПКИ ОБМЕНА, а не самой 1С.
			# Запущен ли 1С-агент — здесь не проверяется (выяснится таймаутом при вызове).
			if self.config.transport == "file":
				from .onec_client import create_onec_client
				temp_client = create_onec_client(self.config, None, None)
				try:
					await temp_client.check_health()
					return {
						"status": "healthy",
						"exchange_dir": "ok",
						"note": "доступна папка обмена; доступность 1С-агента этим не проверяется",
						"auth": {"mode": self.config.auth_mode},
					}
				except Exception as e:
					error_detail = f"{type(e).__name__}: {str(e) or repr(e)}"
					logger.error(f"Папка обмена недоступна: {error_detail}")
					return JSONResponse(
						status_code=503,
						content={
							"status": "unhealthy",
							"exchange_dir": "error",
							"error_details": error_detail,
							"auth": {"mode": self.config.auth_mode},
						},
					)
				finally:
					await temp_client.close()

			try:
				# Проверяем подключение к 1С
				# Используем клиент активной сессии, если есть, иначе создаём временный
				if self.mcp_proxy.session_clients:
					await self.mcp_proxy.session_clients[-1].check_health()
				elif self.config.onec_username is not None:
					# Пароль может быть пустым — в 1С он не всегда задан
					# Нет активной сессии — проверяем 1С напрямую через временный клиент
					from .onec_client import create_onec_client
					temp_client = create_onec_client(
						self.config,
						self.config.onec_username,
						self.config.onec_password or "",
					)
					try:
						await temp_client.check_health()
					finally:
						await temp_client.close()
				else:
					# OAuth2 режим без активной сессии — можем проверить только сам прокси
					return {"status": "healthy", "onec_connection": "not_checked_no_session", "auth": {"mode": self.config.auth_mode}}

				return {"status": "healthy", "onec_connection": "ok", "auth": {"mode": self.config.auth_mode}}
			except Exception as e:
				error_detail = mask_unlock_code(f"{type(e).__name__}: {str(e) or repr(e)}")
				logger.error(f"Ошибка проверки здоровья: {error_detail}")
				return JSONResponse(
					status_code=503,
					content={
						"status": "unhealthy",
						"onec_connection": "error",
						"error_details": error_detail,
						"auth": {"mode": self.config.auth_mode}
					}
				)
		
		# OAuth2 endpoints (если включено)
		if self.config.auth_mode == "oauth2":
			self._register_oauth2_routes()
	
	def _get_public_urls(self, request: Request) -> OAuthURLs:
		if self._public_urls:
			return self._public_urls
		host = request.headers.get("host", "")
		try:
			if not host or "/" in host:
				raise ValueError
			return _oauth_urls(f"{request.url.scheme}://{host}")
		except ValueError:
			raise HTTPException(status_code=400, detail="Некорректный Host") from None

	def _register_oauth2_routes(self):
		"""Регистрация OAuth2 маршрутов."""

		@self.app.get("/.well-known/oauth-protected-resource")
		async def well_known_prm(request: Request):
			"""Protected Resource Metadata (RFC 9728)."""
			urls = self._get_public_urls(request)
			return self.oauth2_service.generate_prm_document(urls.resource, urls.issuer)

		@self.app.get("/.well-known/oauth-authorization-server")
		async def well_known_as_metadata(request: Request):
			"""Authorization Server Metadata (RFC 8414)."""
			base_url = self._get_public_urls(request).issuer
			return {
				"issuer": base_url,
				"authorization_endpoint": f"{base_url}/authorize",
				"token_endpoint": f"{base_url}/token",
				"registration_endpoint": f"{base_url}/register",  # Добавляем registration endpoint
				"revocation_endpoint": f"{base_url}/revoke",  # Отзыв токенов при логауте (RFC 7009)
				"grant_types_supported": [
					"authorization_code",
					"refresh_token"
				],
				"response_types_supported": ["code"],
				"code_challenge_methods_supported": ["S256"],
				"token_endpoint_auth_methods_supported": ["none"],  # Публичный клиент, без client_secret
				"revocation_endpoint_auth_methods_supported": ["none"],
				"authorization_response_iss_parameter_supported": True  # RFC 9207
			}
		
		policy = self._redirects
		form_headers = {
			"Cache-Control": "no-store",
			"Referrer-Policy": "no-referrer",
			"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
		}

		def bound_client(client_id):
			# Старые клиенты могли не передавать client_id при обновлении токенов.
			return client_id if client_id and client_id.startswith(CLIENT_PREFIX) else None

		def callback(login, **params):
			if login.state:
				params["state"] = login.state
			params["iss"] = login.issuer
			separator = "&" if "?" in login.redirect_uri else "?"
			return RedirectResponse(login.redirect_uri + separator + urlencode(params), status_code=302,
									headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

		@self.app.post("/register")
		async def register_client(request: Request):
			"""Динамическая регистрация публичного клиента. Не заменяет согласие пользователя."""
			try:
				body = await request.json()
			except ValueError:
				body = None
			if not isinstance(body, dict):
				return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
			uris = body.get("redirect_uris")
			if (not isinstance(uris, list) or not 1 <= len(uris) <= 32
					or not all(valid_redirect(uri) for uri in uris) or sum(map(len, uris)) > 8192):
				return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
			application_type = body.get("application_type")
			return JSONResponse({
				"client_id": policy.register(uris),
				"client_id_issued_at": int(time()),
				"grant_types": ["authorization_code", "refresh_token"],
				"response_types": ["code"],
				"redirect_uris": uris,
				"token_endpoint_auth_method": "none",
				"application_type": application_type if application_type in ("native", "web") else "web"
			}, status_code=201, headers={"Cache-Control": "no-store"})

		@self.app.get("/authorize")
		async def authorize_get(
			request: Request,
			response_type: str = None,
			client_id: str = None,
			redirect_uri: str = None,
			state: str = None,
			code_challenge: str = None,
			code_challenge_method: str = None
		):
			"""Authorization endpoint - показывает форму логина."""
			# Валидация параметров
			if not all([response_type, client_id, redirect_uri, code_challenge, code_challenge_method]):
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Отсутствуют обязательные параметры OAuth2</p></body></html>",
					status_code=400
				)
			
			if response_type != "code":
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Поддерживается только response_type=code</p></body></html>",
					status_code=400
				)
			
			if code_challenge_method != "S256":
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Поддерживается только code_challenge_method=S256</p></body></html>",
					status_code=400
				)

			if not policy.permits(client_id, redirect_uri):
				return HTMLResponse("Адрес возврата не разрешён. Проверьте регистрацию приложения "
									"и список разрешённых адресов у администратора.", status_code=400, headers=form_headers)

			issuer = self._get_public_urls(request).issuer
			tx = policy.begin(client_id, redirect_uri, state, code_challenge, issuer)
			notice = cancel = ""
			button = "Войти"
			if not is_local(redirect_uri):
				notice = (
					"<p>После входа приложение получит доступ к 1С с вашими правами.</p>"
					f"<p>Код авторизации получит <strong>{escape(destination(redirect_uri))}</strong></p>"
					f"<details><summary>Полный адрес возврата</summary><code>{escape(redirect_uri)}</code></details>"
					"<p>Разрешайте доступ, только если сами начали подключение и узнаёте получателя.</p>"
				)
				button = "Разрешить доступ"
				# Отдельная форма не отправляет логин и пароль при отмене.
				cancel = (f'<form method="post"><input type="hidden" name="tx" value="{tx}">'
						  '<button name="action" value="cancel">Отмена</button></form>')

			# HTML форма для ввода креденшилов 1С
			html_content = f"""
			<!DOCTYPE html>
			<html>
			<head>
				<meta charset="utf-8">
				<meta name="viewport" content="width=device-width, initial-scale=1">
				<title>Авторизация 1С MCP</title>
				<style>
					body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
					h1 {{ color: #333; }}
					form {{ display: flex; flex-direction: column; }}
					label {{ margin-top: 10px; color: #666; }}
					input, button {{ font-size: 16px; }}
					input {{ padding: 8px; margin-top: 5px; border: 1px solid #ddd; border-radius: 4px; }}
					button {{ margin-top: 20px; padding: 10px; background: #0864bc; color: white; border: none; border-radius: 4px; cursor: pointer; }}
					strong, code {{ overflow-wrap: anywhere; }}
					button:hover {{ background: #0056b3; }}
					button[value="cancel"] {{ margin-top: 8px; background: #edf2f7; color: #23344b; }}
					summary {{ cursor: pointer; }}
					.error {{ color: red; margin-top: 10px; }}
				</style>
			</head>
			<body>
				<h1>Вход в 1С</h1>
				{notice}
				<p>Введите учётные данные пользователя 1С</p>
				<form method="post">
					<input type="hidden" name="tx" value="{tx}">
					<label for="username">Логин:</label>
					<input type="text" id="username" name="username" required autofocus>
					
					<label for="password">Пароль:</label>
					<input type="password" id="password" name="password">

					<button type="submit" name="action" value="allow">{button}</button>
				</form>
				{cancel}
			</body>
			</html>
			"""
			page = HTMLResponse(content=html_content, headers=form_headers)
			page.set_cookie("oauth_" + tx[:16], tx, max_age=300, httponly=True, samesite="lax",
							secure=request.url.scheme == "https", path=request.url.path)
			return page

		@self.app.post("/authorize")
		async def authorize_post(
			request: Request,
			tx: str = Form(""),
			action: str = Form(""),
			username: str = Form(""),
			password: str = Form("")
		):
			"""Все параметры авторизации берём из формы, ранее выданной этому браузеру."""
			login = policy.lookup(tx)
			if (not login or request.cookies.get("oauth_" + tx[:16]) != tx
					or self._get_public_urls(request).issuer != login.issuer):
				return HTMLResponse("Форма недействительна. Начните вход заново.", status_code=400, headers=form_headers)
			if action == "cancel":
				policy.consume(tx)
				if policy.allowed or bound_client(login.client_id):
					return callback(login, error="access_denied")
				return HTMLResponse("Вход отменён. Вкладку можно закрыть.", headers=form_headers)
			if action != "allow" or not username:
				return HTMLResponse("Подтвердите вход в приложении.", status_code=400, headers=form_headers)

			# Валидация креденшилов через вызов к 1С health endpoint
			try:
				async with httpx.AsyncClient(timeout=10.0) as client:
					health_url = f"{self.config.onec_url}/hs/{self.config.onec_service_root}/health"
					uc_params = {"uc": self.config.onec_unlock_code} if self.config.onec_unlock_code else None
					response = await client.get(
						health_url,
						auth=httpx.BasicAuth(username, password),
						params=uc_params
					)
					
					if response.status_code == 401:
						error_html = f"""
						<!DOCTYPE html>
						<html>
						<head>
							<meta charset="utf-8">
							<title>Ошибка авторизации</title>
							<style>
								body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
								.error {{ color: red; }}
								a {{ color: #007bff; text-decoration: none; }}
							</style>
						</head>
						<body>
							<h1>Ошибка авторизации</h1>
							<p class="error">Неверный логин или пароль 1С</p>
							<p><a href="javascript:history.back()">← Вернуться назад</a></p>
						</body>
						</html>
						"""
						return HTMLResponse(content=error_html, status_code=401)

					if response.status_code == 403:
						error_html = f"""
						<!DOCTYPE html>
						<html>
						<head>
							<meta charset="utf-8">
							<title>Недостаточно прав</title>
							<style>
								body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
								.error {{ color: red; }}
								.hint {{ color: #555; margin-top: 15px; }}
								a {{ color: #007bff; text-decoration: none; }}
							</style>
						</head>
						<body>
							<h1>Недостаточно прав</h1>
							<p class="error">Пользователь <b>{escape(username)}</b> не имеет прав на работу с MCP HTTP-сервисом в 1С.</p>
							<p class="hint">Обратитесь к администратору 1С для назначения роли с доступом к HTTP-сервису «{self.config.onec_service_root}».</p>
							<p><a href="javascript:history.back()">← Вернуться назад</a></p>
						</body>
						</html>
						"""
						return HTMLResponse(content=error_html, status_code=403)

					if response.status_code != 200:
						logger.warning(f"1С вернула статус {response.status_code} при проверке креденшилов пользователя {username}")
						return HTMLResponse(
							content=f"<html><body><h1>Ошибка</h1><p>1С вернула неожиданный статус {response.status_code}</p></body></html>",
							status_code=502
						)
			except Exception as e:
				logger.error(f"Ошибка проверки креденшилов 1С: {e}")
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Не удалось подключиться к 1С</p></body></html>",
					status_code=503
				)
			
			# После асинхронного запроса повторно проверяем срок и одноразовость формы.
			if not policy.consume(tx):
				return HTMLResponse("Начните вход заново.", status_code=400, headers=form_headers)
			code = self.oauth2_service.generate_authorization_code(
				login=username, password=password, redirect_uri=login.redirect_uri,
				code_challenge=login.challenge, client_id=bound_client(login.client_id)
			)
			return callback(login, code=code)

		@self.app.post("/revoke")
		async def revoke_endpoint(
			token: str = Form(None),
			client_id: str = Form(None),
			token_type_hint: str = Form(None)
		):
			"""Token Revocation (RFC 7009) — логаут клиента.

			Клиент присылает access либо refresh token; отзываем его вместе с парным.
			По стандарту ответ всегда 200, даже если токен неизвестен.
			"""
			if not token:
				return JSONResponse(
					status_code=400,
					content={"error": "invalid_request", "error_description": "Missing token"}
				)

			revoked = self.oauth2_service.revoke_token(token, bound_client(client_id))
			logger.info(f"Запрос отзыва токена (hint={token_type_hint}): {'отозван' if revoked else 'неизвестен серверу'}")
			return JSONResponse(status_code=200, content={})

		@self.app.post("/token")
		async def token_endpoint(
			request: Request,
			grant_type: str = Form(...),
			client_id: str = Form(None),
			code: str = Form(None),
			redirect_uri: str = Form(None),
			code_verifier: str = Form(None),
			refresh_token: str = Form(None),
		):
			"""Token endpoint для обмена code на токены и обновления по refresh token."""

			# Password grant удалён: он выдавал неотзываемый токен simple_base64(login:password),
			# который оседал в конфигах клиентов открытым текстом и обходил логаут.
			if grant_type == "password":
				return JSONResponse(
					status_code=400,
					content={"error": "unsupported_grant_type", "error_description": "Password grant is not supported, use authorization_code"}
				)

			# Authorization Code Grant
			if grant_type == "authorization_code":
				# Обмен code на токены
				if not all([code, redirect_uri, code_verifier]):
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_request", "error_description": "Missing required parameters"}
					)
				
				result = self.oauth2_service.exchange_code_for_tokens(code, redirect_uri, code_verifier, bound_client(client_id))
				if not result:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_grant", "error_description": "Invalid or expired authorization code"}
					)
				
				access_token, token_type, expires_in, refresh = result
				return {
					"access_token": access_token,
					"token_type": token_type,
					"expires_in": expires_in,
					"refresh_token": refresh,
					"scope": "mcp"
				}
			
			elif grant_type == "refresh_token":
				# Обновление токенов
				if not refresh_token:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_request", "error_description": "Missing refresh_token"}
					)
				
				result = self.oauth2_service.refresh_tokens(refresh_token, bound_client(client_id))
				if not result:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_grant", "error_description": "Invalid or expired refresh token"}
					)
				
				access_token, token_type, expires_in, new_refresh = result
				return {
					"access_token": access_token,
					"token_type": token_type,
					"expires_in": expires_in,
					"refresh_token": new_refresh,
					"scope": "mcp"
				}
			
			else:
				return JSONResponse(
					status_code=400,
					content={"error": "unsupported_grant_type", "error_description": f"Grant type '{grant_type}' not supported"}
				)
	
	async def start(self):
		"""Запуск HTTP-сервера."""
		config = uvicorn.Config(
			app=self.app,
			host=self.config.host,
			port=self.config.port,
			log_level=self.config.log_level.lower(),
			access_log=True,
			# Доверяем X-Forwarded-Proto/For от любого адреса: по IP клиента и схеме
			# здесь не принимается никаких решений безопасности, а за reverse-прокси
			# это позволяет строить корректные https-ссылки без MCP_PUBLIC_URL
			forwarded_allow_ips="*"
		)
		# uvicorn.Config создаёт свои обработчики, записи в корневой они не передают
		mask_unlock_code_in_log("uvicorn", "uvicorn.access")
		
		server = uvicorn.Server(config)
		logger.debug(f"Запуск HTTP-сервера на {self.config.host}:{self.config.port}")
		await server.serve()


async def run_http_server(config: Config):
	"""Запуск HTTP-сервера.
	
	Args:
		config: Конфигурация сервера
	"""
	server = MCPHttpServer(config)
	await server.start() 
