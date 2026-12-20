"""Optional authenticated account routes, metadata history and AI explanations."""
import os
import hmac
from dataclasses import replace
from urllib.parse import urlsplit
import time
import re
from threading import Lock
from collections import OrderedDict
from fastapi import APIRouter, Request, HTTPException, Depends
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from security import Store
from message import analyze_message
from phishing import parse_phishing_url, reputation_result, screen_phishing, screen_parsed_phishing, web_risk_lookup

router=APIRouter(prefix="/api/v1")
_lock=Lock()
_windows=OrderedDict()
_store=None
def store():
    global _store
    with _lock:
        if _store is None: _store=Store()
        return _store

def limit(request:Request, scope="scan", count=30, *, seconds=60, shared=False):
    key=f"{scope}:{'global' if shared else (request.client.host if request.client else 'unknown')}"
    redis_url=os.getenv("REDIS_URL")
    if redis_url:
        import redis
        client=redis.Redis.from_url(redis_url,socket_connect_timeout=2,socket_timeout=2)
        try:
            script="local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n"
            hits=client.eval(script,1,"shield:"+key,seconds)
        except redis.RedisError:
            raise HTTPException(503,"Rate limit service unavailable.") from None
    else:
        if os.getenv("SHIELD_ENV")=="production": raise HTTPException(503,"Shared limiter not configured.")
        now=int(time.monotonic())//seconds
        with _lock:
            bucket,hits=_windows.get(key,(now,0))
            hits=hits+1 if bucket==now else 1
            _windows[key]=(now,hits)
            _windows.move_to_end(key)
            if len(_windows)>2048: _windows.popitem(last=False)
    if hits>count: raise HTTPException(429,"Too many requests. Try again later.")

def token_from(request:Request):
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[A-Za-z0-9_-]{43}",auth[7:]):
        raise HTTPException(401,"A valid account session is required.")
    return auth[7:]
def current_user(request:Request):
    limit(request,"session_check",60)
    uid=store().session(token_from(request))
    if uid is None: raise HTTPException(401,"Session expired or revoked.")
    return uid
class Credentials(BaseModel):
    username:str=Field(min_length=3,max_length=32,pattern=r"^[a-zA-Z0-9_.-]+$")
    password:str=Field(min_length=12,max_length=128)
class DeleteAccount(BaseModel):
    password:str=Field(min_length=12,max_length=128)
class RecoverAccount(Credentials):
    recovery_code:str=Field(pattern=r"^[A-Za-z0-9_-]{43}$")
class ScanMessage(BaseModel):
    text:str=Field(min_length=1,max_length=4000)
class PhishingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048, strict=True)
    reputation_consent: StrictBool = False

class DevGuardPhishingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # DevGuard may have already percent-encoded a 2,048-character input.
    url: str = Field(min_length=1, max_length=8192, strict=True)
    credentials_present: StrictBool = False
    reputation_consent: StrictBool = False


def devguard_service_auth(request: Request):
    # This credential is intentionally distinct from user sessions. An unset
    # or malformed configuration disables the integration, never opens it.
    limit(request, "devguard_service_auth", 60)
    expected = os.getenv("SHIELD_DEVGUARD_SERVICE_KEY", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", expected):
        raise HTTPException(503, "DevGuard integration unavailable.")
    supplied = request.headers.getlist("x-ubix-devguard-key")
    if (len(supplied) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", supplied[0])
            or not hmac.compare_digest(supplied[0], expected)):
        raise HTTPException(401, "A valid service credential is required.")
    # Only an authenticated caller can consume the shared service budget.
    limit(request, "devguard_phishing_shared", 30, shared=True)


class Metadata(BaseModel):
    kind:str=Field(pattern=r"^(url|message)$")
    score:int=Field(ge=0,le=100)
    signal_count:int=Field(ge=0,le=30)
class Explain(BaseModel):
    kind:str=Field(pattern=r"^(url|message)$")
    score:int=Field(ge=0,le=100)
    signal_count:int=Field(ge=0,le=30)

@router.post("/auth/register",status_code=201)
def register(data:Credentials,request:Request):
    limit(request,"register",5)
    if not store().register(data.username.lower(),data.password): raise HTTPException(409,"Username unavailable.")
    return {"status":"created"}
@router.post("/auth/login")
def login(data:Credentials,request:Request):
    limit(request,"login",8)
    token=store().login(data.username.lower(),data.password)
    if not token: raise HTTPException(401,"Invalid credentials.")
    return {"access_token":token,"token_type":"bearer","expires_in":28800}
@router.post("/auth/logout")
def logout(request:Request):
    limit(request,"logout",30)
    store().logout(token_from(request))
    return {"status":"signed_out"}
@router.post("/auth/delete-account")
def delete_account(data:DeleteAccount,request:Request,uid:str=Depends(current_user)):
    limit(request,"delete_account",5)
    if not store().delete_account(uid,data.password):
        raise HTTPException(401,"Password incorrect or account unavailable.")
    return {"status":"deleted"}

@router.post("/auth/recovery-code")
def recovery_code(data:DeleteAccount,request:Request,uid:str=Depends(current_user)):
    limit(request,"issue_recovery",5)
    issued=store().issue_recovery(uid,data.password)
    if not issued:
        raise HTTPException(401,"Password incorrect or account unavailable.")
    code, expires = issued
    return {"recovery_code":code,"expires_at":expires}

@router.post("/auth/recover")
def recover(data:RecoverAccount,request:Request):
    limit(request,"recover",5)
    if not store().recover(data.username.lower(),data.recovery_code,data.password):
        raise HTTPException(401,"Invalid or expired recovery code.")
    return {"status":"password_reset"}

@router.post("/messages/scan")
def message(data:ScanMessage,request:Request):
    limit(request)
    try: return analyze_message(data.text)
    except ValueError as exc: raise HTTPException(422,str(exc)) from None
def phishing_lookup(request: Request, consent: bool):
    lookup = None
    if (consent and os.getenv("SHIELD_WEB_RISK_ENABLED") == "true"
            and (key := os.getenv("SHIELD_WEB_RISK_API_KEY", ""))):
        def lookup(normalized_url):
            # Called only after parsing, eligibility checks and explicit consent.
            # Limit voluntary third-party requests independently of heuristic scans.
            try:
                limit(request, "phishing_reputation", 3)
                limit(request, "phishing_reputation_shared_day", 30, seconds=86400, shared=True)
            except HTTPException:
                return reputation_result("unavailable", reason="budget_or_limiter_unavailable")
            return web_risk_lookup(normalized_url, key)
    return lookup


@router.post("/phishing/scan")
def phishing_scan(data: PhishingRequest, request: Request, uid: str = Depends(current_user)):
    """Authenticated, explainable URL assessment; never opens the destination."""
    limit(request, "phishing", 20)
    try:
        return screen_phishing(data.url, reputation_consent=data.reputation_consent,
                               lookup=phishing_lookup(request, data.reputation_consent))
    except ValueError:
        raise HTTPException(422, "Enter a valid HTTP or HTTPS URL.") from None


@router.post("/integrations/devguard/phishing/scan", dependencies=[Depends(devguard_service_auth)])
def devguard_phishing_scan(data: DevGuardPhishingRequest, request: Request):
    """Version-one service contract. No user session or history access."""
    try:
        target = parse_phishing_url(data.url, max_input_length=8192)
    except ValueError:
        raise HTTPException(422, "Enter a valid HTTP or HTTPS URL.") from None
    # DevGuard must strip user information before forwarding. It may send only
    # the origin unless explicitly authorized to send the reputation target.
    parts = urlsplit(target.normalized)
    if target.credentials or "#" in data.url or (
        (not data.reputation_consent or data.credentials_present)
        and (parts.path != "/" or parts.query)
    ):
        raise HTTPException(422, "Send a redacted origin or an eligible consented URL.")
    # Preserve the security indicator without forwarding actual user information.
    target = replace(target, credentials=data.credentials_present)
    report = screen_parsed_phishing(target, reputation_consent=data.reputation_consent,
                                    lookup=phishing_lookup(request, data.reputation_consent))
    return {"contract_version": 1, **report}

@router.post("/history",status_code=201)
def save_history(data:Metadata,request:Request,uid:str=Depends(current_user)):
    limit(request,"history",30)
    store().record(uid,data.kind,data.score,data.signal_count)
    return {"status":"saved"}
@router.get("/history")
def history(request:Request,uid:str=Depends(current_user)):
    limit(request,"history",30)
    return {"items":store().history(uid)}
@router.delete("/history")
def clear_history(request:Request,uid:str=Depends(current_user)):
    limit(request,"history",30)
    store().clear(uid)
    return {"status":"cleared"}
@router.post("/explain")
def explain(data:Explain,request:Request):
    limit(request,"explain",10)
    # No submitted URL, message, credentials or account identifier can reach the model.
    endpoint=os.getenv("AI_CHAT_URL","")
    key=os.getenv("AI_API_KEY","")
    model=os.getenv("AI_MODEL","")
    fallback={"engine":"local guidance","text":"A risk score reflects configured warning signals, not proof of fraud. Verify the sender and destination independently. Do not enter passwords or payment details into unfamiliar pages."}
    if not endpoint or not key or not model:
        return fallback
    if not endpoint.startswith("https://"):
        raise HTTPException(503,"AI endpoint must use HTTPS.")
    # Shared rolling budget protects the free provider against distributed quota abuse.
    try:
        limit(request,"ai_shared_day",40,seconds=86400,shared=True)
    except HTTPException:
        return {**fallback,"engine":"local guidance (AI temporarily unavailable)"}
    import httpx
    try:
        response=httpx.post(endpoint,headers={"Authorization":"Bearer "+key},
            json={"model":model,"messages":[{"role":"system","content":"Explain a heuristic security assessment without claiming a URL is safe. Give two complete, concise sentences of practical defensive guidance, at most 60 words. Do not invent facts."},
            {"role":"user","content":f"Kind: {data.kind}; heuristic score: {data.score}/100; detected signals: {data.signal_count}."}],"max_tokens":768},timeout=10,follow_redirects=False)
        response.raise_for_status()
        choice=response.json()["choices"][0]
        content=choice["message"]["content"]
        if not isinstance(content,str): raise ValueError()
        content=content.strip()
        if choice.get("finish_reason") not in (None,"stop") or not content or len(content)>2000 or not content.endswith((".", "!", "?")):
            raise ValueError()
        return {"engine":"AI explanation (not a verdict)","text":content}
    except (httpx.HTTPError,ValueError,KeyError,IndexError,TypeError):
        return {**fallback,"engine":"local guidance (AI unavailable)"}
