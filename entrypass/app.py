"""HTTP API.

POST /passes          {holder_id}            -> {token, expires_at}
POST /verify          {token, device_id}     -> 200 {admit: true, holder_id} or 4xx {admit: false, reason}
POST /holders/{id}/revoke                    -> 204
"""
from __future__ import annotations

import os
import time
from typing import Callable

from fastapi import FastAPI
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from . import tokens
from .store import GateStore

PASS_TTL_SECONDS = 60


class IssueRequest(BaseModel):
    holder_id: str = Field(min_length=1, max_length=64)


class VerifyRequest(BaseModel):
    token: str = Field(min_length=1, max_length=1024)
    device_id: str = Field(min_length=1, max_length=64)


def create_app(key: bytes | None = None, clock: Callable[[], float] = time.time,
               store: GateStore | None = None) -> FastAPI:
    key = key or os.environ.get("PASS_SIGNING_KEY", "").encode() or os.urandom(32)
    store = store or GateStore()
    app = FastAPI(title="Verified Entry Pass Service")

    def deny(status: int, reason: str) -> JSONResponse:
        return JSONResponse({"admit": False, "reason": reason}, status_code=status)

    @app.post("/passes", status_code=201)
    async def issue(req: IssueRequest):
        if store.is_revoked(req.holder_id):
            return deny(403, "revoked")
        p = tokens.new_pass(req.holder_id, int(clock()), PASS_TTL_SECONDS)
        return {"token": tokens.sign(p, key), "expires_at": p.expires_at}

    @app.post("/verify")
    async def verify(req: VerifyRequest):
        now = clock()
        if not store.allow(req.device_id, now):
            return deny(429, "rate_limited")
        try:
            p = tokens.verify(req.token, key, int(now))
        except tokens.InvalidToken as e:
            return deny(401, e.reason)
        if store.is_revoked(p.holder_id):
            return deny(403, "revoked")
        if not store.claim(p.pass_id, p.expires_at, int(now)):
            return deny(409, "already_used")
        return {"admit": True, "holder_id": p.holder_id}

    @app.post("/holders/{holder_id}/revoke", status_code=204)
    async def revoke(holder_id: str):
        store.revoke(holder_id)
        return Response(status_code=204)

    return app


app = create_app()
