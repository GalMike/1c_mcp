"""Проверки OAuth2 без запуска сервера и обращения к 1С."""

import base64
import hashlib
import os
import re
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx

from src.py_server.config import Config
from src.py_server.http_server import MCPHttpServer


CALLBACK = "https://client.example/oauth/return?team=1&mode=web"
LOCAL = "http://127.0.0.1:51312/callback"
LEGACY = "mcp-public-client"
VERIFIER = "v" * 48
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


def make_server(allowed=None, public_url=None):
	config = Config(
		_env_file=None, auth_mode="oauth2", onec_url="https://example.invalid",
		oauth2_allowed_redirect_uris=allowed, public_url=public_url,
	)
	with patch("src.py_server.http_server.MCPProxy"):
		return MCPHttpServer(config)


def params(uri=CALLBACK, client_id=LEGACY):
	return dict(response_type="code", client_id=client_id, redirect_uri=uri, state="a&b",
				code_challenge=CHALLENGE, code_challenge_method="S256")


def transaction(page):
	assert page.status_code == 200, page.text
	return re.search(r'name="tx" value="([^"]+)"', page.text)[1]


class RedirectTests(unittest.TestCase):
	def test_missing_empty_and_whitespace_env(self):
		for env in ({}, {"MCP_OAUTH2_ALLOWED_REDIRECT_URIS": ""}, {"MCP_OAUTH2_ALLOWED_REDIRECT_URIS": "  "}):
			with patch.dict(os.environ, env, clear=True), patch("src.py_server.http_server.MCPProxy"):
				config = Config(_env_file=None, auth_mode="oauth2", onec_url="https://example.invalid")
				policy = MCPHttpServer(config)._redirects
				for uri in (LOCAL, "http://localhost/cb", "http://[::1]:3011/cb?a=42", CALLBACK, "app:/callback"):
					self.assertTrue(policy.permits(LEGACY, uri))

	def test_configured_list_includes_local_only_if_specified(self):
		policy = make_server(CALLBACK)._redirects
		self.assertFalse(policy.permits(LEGACY, LOCAL))
		policy = make_server("http://127.0.0.1/callback")._redirects
		self.assertTrue(policy.permits(LEGACY, LOCAL))
		self.assertFalse(policy.permits(LEGACY, LOCAL + "/other"))
		self.assertFalse(policy.permits(LEGACY, LOCAL.replace("127.0.0.1", "localhost")))
		self.assertFalse(make_server(LOCAL)._redirects.permits(LEGACY, LOCAL.replace("51312", "51515")))

	def test_external_match_includes_path_port_and_query(self):
		policy = make_server(f"{CALLBACK}, app:/callback")._redirects
		self.assertTrue(policy.permits(LEGACY, CALLBACK))
		self.assertTrue(policy.permits(LEGACY, "app:/callback"))
		for uri in (CALLBACK + "2", CALLBACK.split("?")[0], CALLBACK.replace("return", "Return"),
					CALLBACK.replace(".example", ".example:443")):
			self.assertFalse(policy.permits(LEGACY, uri))

	def test_invalid_addresses(self):
		policy = make_server()._redirects
		for uri in ("", "relative/path", "http://localhost:65536/cb", "http://[::1", "http://localhost/#part",
					"http://localhost.example/cb", "http://192.168.1.10/cb", "https://user@example.com/cb",
					"javascript:alert(1)", "file:///test", "https://example.org/cb?iss=test"):
			self.assertFalse(policy.permits(LEGACY, uri))
		for setting in ("*", "relative/path", "http://localhost:*", f"{CALLBACK},*", ","):
			with self.assertRaisesRegex(ValueError, "MCP_OAUTH2_ALLOWED_REDIRECT_URIS"):
				make_server(setting)


class AuthorizationTests(unittest.IsolatedAsyncioTestCase):
	async def asyncSetUp(self):
		self.server = make_server()
		self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.server.app), base_url="https://proxy.example")
		self.addAsyncCleanup(self.client.aclose)
		backend = patch("src.py_server.http_server.httpx.AsyncClient")
		self.health = backend.start().return_value.__aenter__.return_value.get
		self.addCleanup(backend.stop)
		self.health.return_value = httpx.Response(200)

	async def register(self, *uris):
		r = await self.client.post("/register", json={"redirect_uris": list(uris)})
		self.assertEqual(r.status_code, 201)
		self.assertEqual(r.json()["redirect_uris"], list(uris))
		return r.json()["client_id"]

	async def submit(self, tx, action="allow"):
		return await self.client.post("/authorize", data={"username": "demo", "action": action, "tx": tx})

	async def test_external_confirmation_and_local_login(self):
		for uri in (LOCAL, CALLBACK, "app:/callback", "https://пример.рф/cb"):
			client_id = await self.register(uri)
			page = await self.client.get("/authorize", params=params(uri, client_id))
			self.assertIn("frame-ancestors 'none'", page.headers["content-security-policy"])
			self.assertEqual(page.headers["cache-control"], "no-store")
			self.assertEqual("Разрешить доступ" in page.text, uri != LOCAL)
			self.assertEqual("Отмена" in page.text, uri != LOCAL)
			if uri == LOCAL:
				self.assertIn("Войти", page.text)
			if uri == CALLBACK:
				self.assertIn("<strong>client.example</strong>", page.text)
				self.assertIn("team=1&amp;mode=web", page.text)
			if "пример" in uri:
				self.assertIn("xn--e1afmkfd.xn--p1ai", page.text)

	async def test_cancel_without_login(self):
		client_id = await self.register(CALLBACK)
		tx = transaction(await self.client.get("/authorize", params=params(CALLBACK, client_id)))
		r = await self.client.post("/authorize", data={"tx": tx, "action": "cancel"})
		q = parse_qs(urlsplit(r.headers["location"]).query)
		self.assertNotIn("code", q)
		self.assertEqual(q["error"], ["access_denied"])
		self.assertEqual(q["iss"], ["https://proxy.example"])
		self.assertEqual(q["state"], ["a&b"])
		self.assertEqual((await self.submit(tx)).status_code, 400)
		self.health.assert_not_called()

	async def test_legacy_cancel_has_no_external_redirect(self):
		tx = transaction(await self.client.get("/authorize", params=params()))
		r = await self.submit(tx, "cancel")
		self.assertNotIn("location", r.headers)
		self.health.assert_not_called()

	async def test_dcr_does_not_override_admin(self):
		self.server._redirects.allowed = {CALLBACK}
		client_id = await self.register(LOCAL, CALLBACK)
		for method in ("GET", "POST"):
			r = await self.client.request(method, "/authorize", params=params(LOCAL, client_id))
			self.assertEqual(r.status_code, 400)
			self.assertNotIn("<form", r.text)
		tx = transaction(await self.client.get("/authorize", params=params(CALLBACK, client_id)))
		self.server._redirects.allowed = {LOCAL}
		self.assertEqual((await self.submit(tx)).status_code, 400)
		self.health.assert_not_called()

	async def test_registration_validation(self):
		for body in ({}, [], {"redirect_uris": LOCAL}, {"redirect_uris": [None]}, {"redirect_uris": ["http://example.org"]}):
			self.assertEqual((await self.client.post("/register", json=body)).status_code, 400)
		client_id = await self.register("http://127.0.0.1/callback")
		for uri in (CALLBACK, LOCAL + "?other", LOCAL.replace("127.0.0.1", "localhost")):
			self.assertEqual((await self.client.get("/authorize", params=params(uri, client_id))).status_code, 400)
		self.assertEqual((await self.client.get("/authorize", params=params(LOCAL, client_id))).status_code, 200)

	async def test_browser_binding_expiry_and_consent(self):
		tx = transaction(await self.client.get("/authorize", params=params()))
		self.assertEqual((await self.submit(tx, "")).status_code, 400)
		self.client.cookies.clear()
		self.assertEqual((await self.submit(tx)).status_code, 400)
		tx = transaction(await self.client.get("/authorize", params=params()))
		with patch("src.py_server.auth.redirects.monotonic", return_value=float("inf")):
			self.assertEqual((await self.submit(tx)).status_code, 400)
		self.health.assert_not_called()

	async def test_legacy_client_can_exchange_code_without_client_id(self):
		tx = transaction(await self.client.get("/authorize", params=params(LOCAL)))
		r = await self.submit(tx)
		code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
		data = dict(grant_type="authorization_code", code=code, code_verifier=VERIFIER, redirect_uri=LOCAL)
		self.assertIn("access_token", (await self.client.post("/token", data=data)).json())
		self.assertEqual((await self.client.post("/token", data=data)).status_code, 400)

	async def test_dynamic_loopback_port_fixed_at_exchange_and_pkce_required(self):
		client_id = await self.register("http://127.0.0.1/callback")
		for uri, verifier, status in ((LOCAL + "/other", VERIFIER, 400),
									 (LOCAL.replace("51312", "51515"), VERIFIER, 400),
									 (LOCAL, "bad", 400), (LOCAL, VERIFIER, 200)):
			tx = transaction(await self.client.get("/authorize", params=params(LOCAL, client_id)))
			result = await self.submit(tx)
			code = parse_qs(urlsplit(result.headers["location"]).query)["code"][0]
			data = dict(grant_type="authorization_code", code=code, code_verifier=verifier,
						redirect_uri=uri, client_id=client_id)
			self.assertEqual((await self.client.post("/token", data=data)).status_code, status)

	async def test_external_uri_is_escaped(self):
		uri = "https://client.example/path?<b>=1&test=2"
		r = await self.client.get("/authorize", params=params(uri))
		self.assertIn("&lt;b&gt;=1&amp;test=2", r.text)
		self.assertNotIn("<b>", r.text)

	async def test_full_flow_client_binding_and_rotation(self):
		client_id = await self.register(CALLBACK)
		other = await self.register(CALLBACK)
		self.assertNotEqual(client_id, other)
		tx = transaction(await self.client.get("/authorize", params=params(CALLBACK, client_id)))
		r = await self.client.post("/authorize", params=params(LOCAL, other),
								   data={"tx": tx, "action": "allow", "username": "test"})
		self.assertTrue(r.headers["location"].startswith(CALLBACK + "&"))
		self.assertEqual((await self.submit(tx)).status_code, 400)
		code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
		data = dict(grant_type="authorization_code", code=code, code_verifier=VERIFIER, redirect_uri=CALLBACK)
		for wrong in ("", other, LEGACY):
			self.assertEqual((await self.client.post("/token", data=dict(data, client_id=wrong))).status_code, 400)
		tokens = (await self.client.post("/token", data=dict(data, client_id=client_id))).json()
		self.assertIn("access_token", tokens)
		refresh = dict(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
		await self.client.post("/revoke", data={"token": tokens["access_token"], "client_id": other})
		self.assertEqual((await self.client.post("/token", data=dict(refresh, client_id=other))).status_code, 400)
		rotated = (await self.client.post("/token", data=dict(refresh, client_id=client_id))).json()
		self.assertNotEqual(rotated["refresh_token"], refresh["refresh_token"])
		await self.client.post("/revoke", data={"token": rotated["access_token"], "client_id": client_id})
		refresh.update(client_id=client_id, refresh_token=rotated["refresh_token"])
		self.assertEqual((await self.client.post("/token", data=refresh)).status_code, 400)


class IssuerTests(unittest.IsolatedAsyncioTestCase):
	def test_invalid_public_url(self):
		for url in ("https://", "ftp://example.org", "https://user@example.org", "https://example.org?q",
					"https://example.org#", "https://example.org:65536", "https://bad host", "https://[::1"):
			with self.subTest(url=url), self.assertRaisesRegex(ValueError, "MCP_PUBLIC_URL"):
				make_server(public_url=url)

	async def test_issuer_and_legacy_resource(self):
		for url, expected in (
			("https://AS.Example:443/", "https://as.example"),
			("https://пример.рф/", "https://xn--e1afmkfd.xn--p1ai"),
			("https://xn--e1afmkfd.xn--p1ai", "https://xn--e1afmkfd.xn--p1ai"),
			("https://AS.example:8443/Team/%2F/", "https://as.example:8443/Team/%2F"),
			("https://[::1]:443/", "https://[::1]"),
			("http://localhost:80", "http://localhost"),
			("https://as.example:80", "https://as.example:80"),
			(None, "https://as.example"),
		):
			with self.subTest(url=url):
				await self.check_flow(url, expected)

	async def check_flow(self, url, expected):
		transport = httpx.ASGITransport(app=make_server(CALLBACK, url).app)
		async with httpx.AsyncClient(transport=transport, base_url="https://as.example") as client:
			prm = (await client.get("/.well-known/oauth-protected-resource")).json()
			meta = (await client.get("/.well-known/oauth-authorization-server")).json()
			self.assertEqual(prm["resource"], (url or "https://as.example").rstrip("/"))
			self.assertEqual(prm["authorization_servers"], [expected])
			self.assertEqual(meta["issuer"], expected)
			self.assertTrue(meta["authorization_response_iss_parameter_supported"])
			for doc in (prm, meta):
				self.assertEqual(doc["authorization_endpoint"], expected + "/authorize")
				self.assertEqual(doc["token_endpoint"], expected + "/token")

			tx = transaction(await client.get("/authorize", params=params()))
			headers = {"host": "internal.example:8080"} if url else {}
			with patch("src.py_server.http_server.httpx.AsyncClient") as backend:
				health = backend.return_value.__aenter__.return_value.get
				for status in (401, 403, 200):
					health.return_value = httpx.Response(status)
					response = await client.post("/authorize", headers=headers,
												 data={"username": "test", "tx": tx, "action": "allow"})
					if status != 200:
						self.assertEqual(response.status_code, status)
						self.assertNotIn("location", response.headers)
			self.assertEqual(response.status_code, 302)
			location = response.headers["location"]
			self.assertTrue(location.startswith(CALLBACK + "&"))
			query = parse_qs(urlsplit(location).query)
			self.assertEqual(query["iss"], [expected])
			self.assertEqual(query["state"], ["a&b"])

	async def test_host_fallback(self):
		transport = httpx.ASGITransport(app=make_server().app)
		async with httpx.AsyncClient(transport=transport, base_url="https://as.example") as client:
			path = "/.well-known/oauth-authorization-server"
			response = await client.get(path, headers={"host": "AS.example:443"})
			self.assertEqual(response.json()["issuer"], "https://as.example")
			response = await client.get(path, headers={"host": "as.example/path"})
			self.assertEqual(response.status_code, 400)

	async def test_registration_keeps_old_callback(self):
		transport = httpx.ASGITransport(app=make_server().app)
		async with httpx.AsyncClient(transport=transport, base_url="https://as.example") as client:
			for value in ("native", "web", None, [], "unknown"):
				body = {"redirect_uris": ["http://127.0.0.1:51312/callback/old-id"], "application_type": value}
				result = (await client.post("/register", json=body)).json()
				self.assertEqual(result["application_type"], "native" if value == "native" else "web")
				self.assertEqual(result["redirect_uris"], body["redirect_uris"])
