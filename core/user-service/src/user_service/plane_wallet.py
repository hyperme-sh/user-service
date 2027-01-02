"""Identity wallet operations backed by the private Plane listener."""
from datetime import datetime
import os

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from user_service.identity_command import Command, authenticate
from eth_utils import is_hex_address, to_checksum_address
from user_service.plane_read import NO_STORE, plane_post

READ = "PLANE_USER_WALLET_READ_TOKEN"
WRITE = "PLANE_USER_WALLET_WRITE_TOKEN"
UNAVAILABLE = "Wallet authority unavailable"
router = APIRouter(prefix="/internal/identity", dependencies=[Depends(authenticate)])


def normalize_wallet_address(value):
    if not isinstance(value, str) or not is_hex_address(value):
        raise ValueError()
    return to_checksum_address(value)


def unavailable():
    return HTTPException(503, UNAVAILABLE, headers=NO_STORE)


def configuration_error():
    tokens = {}
    for name in (READ, WRITE, "AUTH_IDENTITY_OWNER_TOKEN"):
        value = os.getenv(name, "").strip()
        if not value:
            return f"Missing {name}"
        if value in tokens:
            return f"{name} and {tokens[value]} must differ"
        tokens[value] = name
    return None


def checked_binding(value, subject):
    if not isinstance(value, dict) or set(value) != {"keycloak_sub", "email", "wallet_address", "bound_at"}:
        raise unavailable()
    if value["keycloak_sub"] != subject or not isinstance(value["email"], (str, type(None))):
        raise unavailable()
    try:
        if (datetime.fromisoformat(value["bound_at"]).tzinfo is None
                or normalize_wallet_address(value["wallet_address"]) != value["wallet_address"]):
            raise unavailable()
    except (TypeError, ValueError):
        raise unavailable() from None
    return value


async def exchange(query, caller, *, write=False):
    if error := configuration_error():
        raise HTTPException(503, error, headers=NO_STORE)
    reply = await plane_post(
        query, caller, operation="wallet-binding/bind" if write else "wallet-binding",
        token_env_var=WRITE if write else READ, unavailable=UNAVAILABLE, max_bytes=16384,
        errors={409: "Wallet command ID already has another payload"} if write else None,
    )
    if not isinstance(reply, dict) or reply.get("subject") != query["subject"]:
        raise unavailable()
    return reply


async def lookup(subject, caller=None):
    reply = await exchange(dict(subject=subject), caller)
    if set(reply) != {"subject", "binding"}:
        raise unavailable()
    return None if reply["binding"] is None else checked_binding(reply["binding"], subject)


@router.get("/wallet-command-contract")
def contract():
    return JSONResponse({"wallet_command_version": int(configuration_error() is None)}, headers=NO_STORE)


@router.post("/get-wallet")
async def get_wallet(command: Command, request: Request):
    if not command.subject or command.command_id is not None:
        raise HTTPException(422, "Expected verified subject without command ID")
    return JSONResponse(await lookup(command.subject, request.headers["authorization"]), headers=NO_STORE)


@router.post("/bind-wallet")
async def bind_wallet(command: Command, request: Request):
    if not command.subject or not command.wallet_address:
        raise HTTPException(422, "Verified subject and wallet required")
    query = command.model_dump(mode="json", include={"subject", "email", "wallet_address", "command_id"})
    reply = await exchange(query, request.headers["authorization"], write=True)
    if "command_id" not in reply or reply["command_id"] != query["command_id"]:
        raise unavailable()
    del reply["subject"]
    if reply == dict(status="rejected", command_id=query["command_id"], detail="Wallet binding was rejected"):
        if command.command_id is None:
            raise HTTPException(409, reply["detail"], headers=NO_STORE)
        return JSONResponse(reply, headers=NO_STORE)
    if set(reply) != {"command_id", "status", "binding"} or reply["status"] != "applied":
        raise unavailable()
    binding = checked_binding(reply["binding"], command.subject)
    try:
        if (binding["email"] != command.email
                or binding["wallet_address"] != normalize_wallet_address(command.wallet_address)):
            raise unavailable()
    except ValueError:
        raise unavailable() from None
    return JSONResponse(reply if command.command_id else binding, headers=NO_STORE)
