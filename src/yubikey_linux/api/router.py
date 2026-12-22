"""Tiny HTTP router (method + path template -> handler), independent of the server.

Keeping routing separate from :mod:`http.server` makes every endpoint unit
testable by calling :meth:`Router.dispatch` directly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

Handler = Callable[["Request"], "Response"]


@dataclass
class Request:
    """Parsed request passed to handlers."""

    method: str
    path: str
    params: Dict[str, str] = field(default_factory=dict)
    query: Dict[str, List[str]] = field(default_factory=dict)
    body: Any = None
    headers: Dict[str, str] = field(default_factory=dict)

    def q(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """First value of query parameter ``name``."""
        v = self.query.get(name)
        return v[0] if v else default


@dataclass
class Response:
    """Handler result (JSON-serialisable ``body``)."""

    status: int
    body: Any = None
    headers: Dict[str, str] = field(default_factory=dict)


class HttpError(Exception):
    """Raised by handlers to return an error response."""

    def __init__(self, status: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.status, self.message, self.hint = status, message, hint


class Router:
    """Registers routes with ``{name}`` path parameters."""

    def __init__(self) -> None:
        self._routes: List[Tuple[str, re.Pattern, str, Handler]] = []

    def route(self, method: str, template: str) -> Callable[[Handler], Handler]:
        """Decorator registering a handler."""
        rx = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", template) + "$")

        def deco(fn: Handler) -> Handler:
            self._routes.append((method.upper(), rx, template, fn))
            return fn
        return deco

    def routes(self) -> List[Tuple[str, str]]:
        """``(method, template)`` of every route."""
        return [(m, t) for m, _, t, _ in self._routes]

    def dispatch(self, req: Request) -> Response:
        """Find and call the handler; map errors to JSON responses."""
        allowed = []
        for method, rx, _, fn in self._routes:
            m = rx.match(req.path)
            if not m:
                continue
            if method != req.method.upper():
                allowed.append(method)
                continue
            req.params = m.groupdict()
            try:
                return fn(req)
            except HttpError as exc:
                return Response(exc.status, {"error": exc.message, "hint": exc.hint})
        if allowed:
            return Response(405, {"error": "method not allowed"}, {"Allow": ", ".join(allowed)})
        return Response(404, {"error": f"no route for {req.path}"})
